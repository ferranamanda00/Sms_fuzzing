#!/usr/bin/env python3
"""
Sistema único de análisis forense SMS/GSM.

Reúne en un solo ejecutable el parser de PDUs/SMPP/capturas, el detector de
canales ocultos V1, V2 y V4 (iMelody), el extractor de payloads y el validador del
documento técnico.

Subcomandos:
  detectar  Analiza una captura PCAP/PCAPNG o una PDU hexadecimal.
  extraer   Extrae los payloads ocultos de una captura o PDU.
  validar   Valida las PDUs y codificaciones del DOCX técnico.
  autotest  Ejecuta las pruebas internas del detector.
"""

from __future__ import annotations

import argparse
import html
import re
import struct
import sys
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

GSMTAP_PORT = 4729
SMPP_PORTS = {2775, 3550}

# Alfabeto GSM 7-bit por defecto (3GPP TS 23.038, cláusula 6.2.1)
GSM7_BASIC = (
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
)
# Tabla de extensión GSM 7-bit (precedida del septeto ESC 0x1B)
GSM7_EXT = {
    0x0A: "\f", 0x14: "^", 0x28: "{", 0x29: "}", 0x2F: "\\",
    0x3C: "[", 0x3D: "~", 0x3E: "]", 0x40: "|", 0x65: "€",
}


def classify_dcs(dcs: int) -> Dict[str, Any]:
    """Clasifica TP-DCS según 3GPP TS 23.038 (cláusula 4).

    Devuelve el juego de caracteres efectivo ('7bit', '8bit' o 'ucs2'), si
    está comprimido y si el valor es reservado (los reservados se tratan como
    GSM 7-bit por norma).
    """
    group = (dcs >> 4) & 0x0F
    compressed = False
    reserved = False
    if group <= 7:
        # 00xx: General Data Coding; 01xx: Message Marked for Automatic Deletion.
        coding = (dcs >> 2) & 0x03
        compressed = bool(dcs & 0x20)
        if coding == 0:
            codec = '7bit'
        elif coding == 1:
            codec = '8bit'
        elif coding == 2:
            codec = 'ucs2'
        else:
            codec = '7bit'
            reserved = True
    elif group <= 11:
        # 1000..1011: grupos reservados; se asume GSM 7-bit.
        codec = '7bit'
        reserved = True
    elif group in (12, 13):
        # MWI Discard / Store Message: texto GSM 7-bit.
        codec = '7bit'
    elif group == 14:
        # MWI Store Message: texto UCS-2 sin comprimir.
        codec = 'ucs2'
    else:
        # 1111: Data coding/message class (bit 2: 0 = 7-bit, 1 = 8-bit).
        codec = '8bit' if (dcs & 0x04) else '7bit'
    return {
        'codec': codec,
        'compressed': compressed,
        'reserved': reserved,
        'class_present': bool(group <= 7 and (dcs & 0x10)) or group == 15,
    }


def decode_gsm7_septets(data: bytes, num_septets: int, bit_offset: int = 0) -> str:
    """Decodifica septetos GSM 7-bit empaquetados (LSB primero).

    ``bit_offset`` permite saltar los bits de relleno iniciales (por ejemplo,
    tras un UDH que no cae en frontera de septeto). Soporta la tabla de
    extensión GSM (ESC 0x1B).
    """
    if num_septets <= 0 or not data:
        return ""
    sep_values: List[int] = []
    for i in range(num_septets):
        bitpos = bit_offset + i * 7
        bytepos = bitpos // 8
        shift = bitpos % 8
        if bytepos >= len(data):
            break
        val = data[bytepos] >> shift
        if shift > 1 and bytepos + 1 < len(data):
            val |= data[bytepos + 1] << (8 - shift)
        sep_values.append(val & 0x7F)

    out: List[str] = []
    i = 0
    while i < len(sep_values):
        s = sep_values[i]
        if s == 0x1B:
            if i + 1 < len(sep_values) and sep_values[i + 1] in GSM7_EXT:
                out.append(GSM7_EXT[sep_values[i + 1]])
                i += 2
                continue
            out.append(' ')
            i += 1
            continue
        if 0 <= s < len(GSM7_BASIC):
            ch = GSM7_BASIC[s]
            if ch != '\x1b':
                out.append(ch)
            else:
                out.append(' ')
        else:
            out.append('?')
        i += 1
    return "".join(out)


def decode_ucs2(data: bytes) -> str:
    if len(data) % 2:
        data = data[:-1]
    try:
        return data.decode('utf-16-be', errors='replace')
    except Exception:
        return ""


def _add_anomaly(anomalies: List[Dict[str, str]], vector: str,
                 risk: str, details: str) -> None:
    anomalies.append({"vector": vector, "risk": risk, "details": details})


def decode_bcd_digits(data: bytes, toa: int) -> str:
    digits: List[str] = []
    for b in data:
        low = b & 0x0F
        high = (b >> 4) & 0x0F
        if low <= 9:
            digits.append(str(low))
        if high <= 9:
            digits.append(str(high))
    number = "".join(digits)
    if (toa & 0x70) == 0x10 and number:
        number = "+" + number
    return number


def parse_smsc_prefix(raw: bytes, start: int = 0) -> Optional[Tuple[int, str, str]]:
    """Intenta interpretar ``raw[start:]`` como prefijo SMSC.

    Devuelve ``(next_idx, direccion, descripcion)`` o ``None`` si el prefijo
    no es estructuralmente válido. El campo longitud SMSC cuenta octetos
    (TOA + dirección BCD), no semi-octetos.
    """
    if start + 2 > len(raw):
        return None
    length = raw[start]
    if length == 0:
        return (start + 1, "", "Ninguno (0x00)")
    if start + 1 + length >= len(raw):
        return None
    toa = raw[start + 1]
    if (toa & 0x80) == 0:
        return None
    addr_bytes = raw[start + 2:start + 1 + length]
    addr = decode_bcd_digits(addr_bytes, toa)
    return (start + 1 + length, addr if addr else f"SMSC Len {length}",
            addr if addr else f"SMSC Len {length}")


def dissect_udh(user_data: bytes) -> Dict[str, Any]:
    """Disecciona un UDH (TP-UD comenzando por UDHL) y localiza sus IE."""
    info: Dict[str, Any] = {
        'present': False,
        'valid': False,
        'udhl': 0,
        'ies': [],
        'payload_after': b'',
        'anomalies': [],
    }
    if not user_data:
        return info

    udhl = user_data[0]
    info['present'] = True
    info['udhl'] = udhl
    if udhl > len(user_data) - 1:
        return info

    info['valid'] = True
    udh_bytes = user_data[1:1 + udhl]
    info['payload_after'] = user_data[1 + udhl:]

    u_idx = 0
    while u_idx < len(udh_bytes):
        if u_idx + 1 >= len(udh_bytes):
            break
        iei = udh_bytes[u_idx]
        iedl = udh_bytes[u_idx + 1]
        if u_idx + 2 + iedl > len(udh_bytes):
            break
        ied = udh_bytes[u_idx + 2:u_idx + 2 + iedl]
        info['ies'].append({'iei': iei, 'iedl': iedl, 'ied': ied})
        u_idx += 2 + iedl
    return info


def parse_smpp_pdu(smpp_data: bytes) -> Optional[Dict[str, Any]]:
    """Parsea una trama SMPP completa (submit_sm o deliver_sm)."""
    if len(smpp_data) < 16:
        return None
    cmd_len, cmd_id, cmd_status, seq_num = struct.unpack('>IIII', smpp_data[:16])
    if cmd_len < 16 or cmd_len > len(smpp_data):
        return None
    if cmd_id not in (0x00000004, 0x00000005):  # submit_sm, deliver_sm
        return None

    data = smpp_data[:cmd_len]
    idx = 16

    def read_u8(cur: int) -> Tuple[int, int]:
        if cur >= len(data):
            raise ValueError("SMPP truncado")
        return data[cur], cur + 1

    def read_cstring(cur: int) -> Tuple[str, int]:
        end = data.find(b'\x00', cur)
        if end == -1:
            raise ValueError("C-string SMPP sin terminador")
        return data[cur:end].decode('latin-1', errors='ignore'), end + 1

    try:
        service_type, idx = read_cstring(idx)
        src_ton, idx = read_u8(idx)
        src_npi, idx = read_u8(idx)
        source_addr, idx = read_cstring(idx)
        dst_ton, idx = read_u8(idx)
        dst_npi, idx = read_u8(idx)
        destination_addr, idx = read_cstring(idx)
        esm_class, idx = read_u8(idx)
        protocol_id, idx = read_u8(idx)
        priority_flag, idx = read_u8(idx)
        schedule_delivery_time, idx = read_cstring(idx)
        validity_period, idx = read_cstring(idx)
        registered_delivery, idx = read_u8(idx)
        replace_if_present_flag, idx = read_u8(idx)
        data_coding, idx = read_u8(idx)
        sm_default_msg_id, idx = read_u8(idx)
        sm_length, idx = read_u8(idx)
        if idx + sm_length > len(data):
            return None
        short_message = data[idx:idx + sm_length]
        idx += sm_length

        tlvs: Dict[int, bytes] = {}
        while idx + 4 <= len(data):
            t_tag, t_len = struct.unpack('>HH', data[idx:idx + 4])
            idx += 4
            if idx + t_len > len(data):
                break
            tlvs[t_tag] = data[idx:idx + t_len]
            idx += t_len

        if sm_length == 0 and 0x0424 in tlvs:
            short_message = tlvs[0x0424]
        elif sm_length > 0 and 0x0424 in tlvs:
            # En SMPP no deben viajar ambos; se marca como TLV ignorado.
            pass

        msg_type = "SMS-SUBMIT" if cmd_id == 0x00000004 else "SMS-DELIVER"
        udhi = (esm_class >> 6) & 0x01
        srr = registered_delivery & 0x01
        return {
            "type": msg_type,
            "sender": source_addr,
            "recipient": destination_addr,
            "dcs": data_coding,
            "pid": protocol_id,
            "udhi": udhi,
            "srr": srr,
            "short_message": short_message,
            "command_length": cmd_len,
            "command_id": cmd_id,
            "command_status": cmd_status,
            "sequence_number": seq_num,
            "service_type": service_type,
            "esm_class": esm_class,
            "registered_delivery": registered_delivery,
            "tlvs": tlvs,
        }
    except Exception:
        return None


def is_valid_gsmtap_header(udp_data: bytes, src_port: int, dst_port: int) -> bool:
    """Valida cabecera GSMTAP y exige el puerto UDP estándar 4729."""
    if src_port != GSMTAP_PORT and dst_port != GSMTAP_PORT:
        return False
    if len(udp_data) < 16:
        return False
    version = udp_data[0]
    hdr_len_words = udp_data[1]
    msg_type = udp_data[2]
    return (
        version == 0x02
        and hdr_len_words >= 4
        and (hdr_len_words * 4) <= len(udp_data)
        and 1 <= msg_type <= 15
    )


def parse_pcap_stream(filepath: str) -> List[Tuple[str, Any]]:
    """Extrae PDUs y mensajes SMPP de un PCAP/PCAPNG o volcado hexadecimal."""
    packets: List[Tuple[str, Any]] = []
    with open(filepath, 'rb') as f:
        data = f.read()
    if len(data) < 24:
        return packets
    magic = data[0:4]

    classic_magics = {
        b'\xd4\xc3\xb2\xa1': '<',
        b'\xa1\xb2\xc3\xd4': '>',
        b'\x4d\x3c\xb2\xa1': '<',  # nanosegundos, little-endian
        b'\xa1\xb2\x3c\x4d': '>',  # nanosegundos, big-endian
    }
    if magic in classic_magics:
        endian = classic_magics[magic]
        network_type = struct.unpack(endian + 'I', data[20:24])[0]
        offset = 24
        pkt_cnt = 0
        while offset + 16 <= len(data):
            _ts_sec, _ts_frac, incl_len, _orig_len = struct.unpack(
                endian + 'IIII', data[offset:offset + 16])
            offset += 16
            if incl_len <= 0 or offset + incl_len > len(data):
                break
            pkt_payload = data[offset:offset + incl_len]
            offset += incl_len
            pkt_cnt += 1
            packets.extend(extract_sms_from_raw_packet(pkt_cnt, network_type, pkt_payload))

    elif magic == b'\x0a\x0d\x0d\x0a':  # PCAPNG
        offset = 0
        pkt_cnt = 0
        endian = '<'
        link_types: List[int] = []
        while offset + 12 <= len(data):
            block_type_raw = data[offset:offset + 4]
            if block_type_raw == b'\x0a\x0d\x0d\x0a':  # Section Header Block
                bom = data[offset + 8:offset + 12]
                if bom == b'\x1a\x2b\x3c\x4d':
                    endian = '>'
                elif bom == b'\x4d\x3c\x2b\x1a':
                    endian = '<'
                else:
                    break
                block_type = 0x0A0D0D0A
                block_len = struct.unpack(endian + 'I', data[offset + 4:offset + 8])[0]
                link_types = []
            else:
                block_type, block_len = struct.unpack(
                    endian + 'II', data[offset:offset + 8])
            if block_len < 12 or block_len > len(data) - offset:
                break
            block_body = data[offset + 8:offset + block_len - 4]
            body = block_body

            if block_type == 0x00000001:  # Interface Description Block
                if len(body) >= 8:
                    linktype = struct.unpack(endian + 'H', body[0:2])[0]
                    link_types.append(linktype)
            elif block_type == 0x00000006:  # Enhanced Packet Block
                if len(body) >= 20:
                    interface_id = struct.unpack(endian + 'I', body[0:4])[0]
                    cap_len = struct.unpack(endian + 'I', body[12:16])[0]
                    if 20 + cap_len <= len(body):
                        pkt_data = body[20:20 + cap_len]
                        link = link_types[interface_id] if interface_id < len(link_types) else 1
                        pkt_cnt += 1
                        packets.extend(extract_sms_from_raw_packet(pkt_cnt, link, pkt_data))
            elif block_type == 0x00000003:  # Simple Packet Block
                if len(body) >= 4:
                    orig_len = struct.unpack(endian + 'I', body[0:4])[0]
                    pkt_data = body[4:4 + orig_len] if orig_len <= len(body) - 4 else body[4:]
                    link = link_types[0] if link_types else 1
                    pkt_cnt += 1
                    packets.extend(extract_sms_from_raw_packet(pkt_cnt, link, pkt_data))
            elif block_type == 0x00000002:  # Obsolete Packet Block
                if len(body) >= 20:
                    interface_id = struct.unpack(endian + 'H', body[0:2])[0]
                    cap_len = struct.unpack(endian + 'I', body[12:16])[0]
                    if 20 + cap_len <= len(body):
                        pkt_data = body[20:20 + cap_len]
                        link = link_types[interface_id] if interface_id < len(link_types) else 1
                        pkt_cnt += 1
                        packets.extend(extract_sms_from_raw_packet(pkt_cnt, link, pkt_data))

            offset += block_len

    else:
        hex_text = data.decode('ascii', errors='ignore')
        matches = re.findall(r'([0-9A-Fa-f]{20,})', hex_text)
        for i, m in enumerate(matches, 1):
            try:
                packets.append((f"Hex Stream #{i}", bytes.fromhex(m)))
            except Exception:
                pass
    return packets


def extract_sms_from_raw_packet(pkt_num: int, link_type: int,
                                raw_pkt: bytes) -> List[Tuple[str, Any]]:
    results: List[Tuple[str, Any]] = []
    idx = 0
    eth_type = 0x0800

    if link_type == 1:  # DLT_EN10MB
        if len(raw_pkt) < 14:
            return results
        eth_type = struct.unpack('>H', raw_pkt[12:14])[0]
        idx = 14
        while eth_type in (0x8100, 0x88A8):  # VLAN
            if len(raw_pkt) < idx + 4:
                return results
            eth_type = struct.unpack('>H', raw_pkt[idx + 2:idx + 4])[0]
            idx += 4
    elif link_type == 113:  # DLT_LINUX_SLL
        if len(raw_pkt) < 16:
            return results
        eth_type = struct.unpack('>H', raw_pkt[14:16])[0]
        idx = 16
    elif link_type == 276:  # DLT_LINUX_SLL2
        if len(raw_pkt) < 20:
            return results
        eth_type = struct.unpack('>H', raw_pkt[0:2])[0]
        idx = 20
    elif link_type in (101, 228):  # DLT_RAW / LINKTYPE_IPV4
        if not raw_pkt:
            return results
        version = (raw_pkt[0] >> 4) & 0x0F
        if link_type == 101:
            eth_type = 0x86DD if version == 6 else 0x0800
        else:
            eth_type = 0x0800
        idx = 0
    elif link_type == 229:  # LINKTYPE_IPV6
        eth_type = 0x86DD
        idx = 0
    else:
        eth_type = 0x0800
        idx = 0

    proto = 0
    l4_payload: bytes = b''
    if eth_type == 0x0800:  # IPv4
        if len(raw_pkt) < idx + 20:
            return results
        if (raw_pkt[idx] >> 4) != 4:
            l4_payload = raw_pkt[idx:]
            eth_type = 0
        else:
            ip_hdr_len = (raw_pkt[idx] & 0x0F) * 4
            if ip_hdr_len < 20 or idx + ip_hdr_len > len(raw_pkt):
                return results
            total_len = struct.unpack('>H', raw_pkt[idx + 2:idx + 4])[0]
            frag_field = struct.unpack('>H', raw_pkt[idx + 6:idx + 8])[0]
            proto = raw_pkt[idx + 9]
            ip_end = idx + total_len if total_len >= ip_hdr_len and idx + total_len <= len(raw_pkt) else len(raw_pkt)
            frag_offset = frag_field & 0x1FFF
            if frag_offset != 0:
                return results
            l4_payload = raw_pkt[idx + ip_hdr_len:ip_end]
    elif eth_type == 0x86DD:  # IPv6
        if len(raw_pkt) < idx + 40:
            return results
        if (raw_pkt[idx] >> 4) != 6:
            return results
        payload_len = struct.unpack('>H', raw_pkt[idx + 4:idx + 6])[0]
        next_hdr = raw_pkt[idx + 6]
        end = min(len(raw_pkt), idx + 40 + payload_len) if payload_len else len(raw_pkt)
        pos = idx + 40
        # Saltar cabeceras de extensión comunes (Hop-by-hop, Routing, Fragment)
        while next_hdr in (0, 43, 44, 60):
            if next_hdr == 44:
                if pos + 8 > end:
                    return results
                next_hdr = raw_pkt[pos]
                if struct.unpack('>H', raw_pkt[pos + 2:pos + 4])[0] & 0xFFF8:
                    return results
                pos += 8
            else:
                if pos + 2 > end:
                    return results
                next_hdr, ext_len = raw_pkt[pos], (raw_pkt[pos + 1] + 1) * 8
                pos += ext_len
        if pos > end:
            return results
        proto = next_hdr
        l4_payload = raw_pkt[pos:end]
    else:
        l4_payload = raw_pkt[idx:]

    if not l4_payload:
        return results

    if proto == 17:  # UDP
        if len(l4_payload) >= 8:
            src_port, dst_port, udp_len = struct.unpack('>HHH', l4_payload[:6])
            if udp_len < 8:
                return results
            end = min(udp_len, len(l4_payload))
            udp_data = l4_payload[8:end]
            if is_valid_gsmtap_header(udp_data, src_port, dst_port):
                gsmtap_hdr_len = udp_data[1] * 4
                pdu_bytes = udp_data[gsmtap_hdr_len:]
                if len(pdu_bytes) >= 3:
                    results.append((f"Paquete #{pkt_num} [GSMTAP UDP/{dst_port}]", pdu_bytes))

    elif proto == 6:  # TCP / SMPP
        if len(l4_payload) >= 20:
            src_port, dst_port = struct.unpack('>HH', l4_payload[:4])
            tcp_hdr_len = ((l4_payload[12] >> 4) & 0x0F) * 4
            if tcp_hdr_len >= 20 and tcp_hdr_len <= len(l4_payload):
                smpp_data = l4_payload[tcp_hdr_len:]
                if len(smpp_data) >= 16 and (src_port in SMPP_PORTS or dst_port in SMPP_PORTS):
                    pos = 0
                    while pos + 16 <= len(smpp_data):
                        cmd_len = struct.unpack('>I', smpp_data[pos:pos + 4])[0]
                        if cmd_len < 16 or cmd_len > 65536:
                            break
                        if pos + cmd_len > len(smpp_data):
                            # Sin reensamblado TCP: trama parcial, se ignora.
                            break
                        frame = smpp_data[pos:pos + cmd_len]
                        smpp_parsed = parse_smpp_pdu(frame)
                        if smpp_parsed:
                            results.append((f"Paquete #{pkt_num} [SMPP TCP/{dst_port}]", smpp_parsed))
                        pos += cmd_len

    if not results and len(l4_payload) >= 5:
        results.append((f"Paquete #{pkt_num} [Raw Payload]", l4_payload))
    return results


class StatefulSMSAnalyzer:
    """Correlación con estado: V2 (referencia CSMS con texto ASCII)."""

    def __init__(self):
        self.csms_history = defaultdict(list)

    def register_message(self, sender: str, recipient: str, dcs: int,
                         srr_flag: Optional[int], msg_type: str,
                         csms_info: Optional[Tuple[str, int, int]], pdu_id: str):
        if csms_info:
            ref_hex, total, seq = csms_info
            csms_sender = sender if sender else f"MO->{recipient or 'DESCONOCIDO'}"
            self.csms_history[(csms_sender, ref_hex)].append((seq, total, pdu_id))

    def evaluate_correlations(self) -> List[Dict[str, Any]]:
        anomalies: List[Dict[str, Any]] = []

        # V2: referencias ASCII en CSMS (correlación entre fragmentos).
        for (sender, ref_hex), parts in self.csms_history.items():
            if len(parts) >= 2:
                try:
                    ref_bytes = bytes.fromhex(ref_hex)
                except Exception:
                    continue
                if len(ref_bytes) > 0 and all(32 <= b <= 126 for b in ref_bytes):
                    ascii_str = ref_bytes.decode('ascii', errors='ignore')
                    pdu_ids = ", ".join(p[2] for p in parts)
                    anomalies.append({
                        "pdu_id": f"Emisor {sender}",
                        "vector": "V2 · CSMS Reference Number (Texto ASCII Oculto)",
                        "risk": "ALTO (Canal Encubierto Confirmado en UDH CSMS)",
                        "details": f"El campo referencia de CSMS '0x{ref_hex}' contiene texto ASCII imprimible ('{ascii_str}') en PDUs: {pdu_ids}"
                    })
        return anomalies


class SMSAnomalyDetector:
    def __init__(self, smsc_mode: str = "auto"):
        self.anomalies_found: List[Dict[str, Any]] = []
        self.stateful_analyzer = StatefulSMSAnalyzer()
        self.smsc_mode = smsc_mode  # "auto", "yes", "no"

    # ------------------------------------------------------------------
    # Direcciones
    # ------------------------------------------------------------------
    def parse_bcd_address(self, raw: bytes, start_idx: int) -> Tuple[str, int, int]:
        """Parsea TP-OA/TP-DA/TP-RA: [len][TOA][valor]. Devuelve (addr, idx, toa)."""
        if start_idx >= len(raw):
            raise ValueError("Dirección truncada (falta octeto de longitud)")
        digits_count = raw[start_idx]
        start_idx += 1
        if start_idx >= len(raw):
            raise ValueError("Dirección truncada (falta TOA)")
        toa = raw[start_idx]
        start_idx += 1
        num_bytes = (digits_count + 1) // 2
        if start_idx + num_bytes > len(raw):
            raise ValueError(f"Dirección BCD truncada (esperados {num_bytes} bytes)")
        addr_data = raw[start_idx:start_idx + num_bytes]
        start_idx += num_bytes
        ton = (toa >> 4) & 0x07
        if ton == 5:  # alfanumérico: empaquetado GSM 7-bit
            # La longitud se expresa en semi-octetos; se aproxima el número de
            # septetos útiles para mostrar la dirección.
            num_septets = (digits_count * 4) // 7
            phone_num = decode_gsm7_septets(addr_data, max(1, num_septets), 0)
        else:
            phone_num = decode_bcd_digits(addr_data, toa)
            prefix = '+' if phone_num.startswith('+') else ''
            body = phone_num[len(prefix):]
            if len(body) > digits_count:
                body = body[:digits_count]
            phone_num = prefix + body
        return (phone_num, start_idx, toa)

    def detect_smsc_prefix(self, raw: bytes) -> Tuple[bool, int, str]:
        if self.smsc_mode == "no":
            return (False, 0, "")
        parsed = parse_smsc_prefix(raw, 0)
        if parsed:
            next_idx, addr, desc = parsed
            return (True, next_idx, addr)
        if self.smsc_mode == "yes":
            return (False, 0, "")
        return (False, 0, "")

    # ------------------------------------------------------------------
    # Inspección semántica (UDH: V1/V2 e iMelody/V4)
    # ------------------------------------------------------------------
    def _inspect_semantics(self, pid: int, dcs: int, udhi: int, user_data: bytes,
                           msg_type: str, mti: int, packet_id: str
                           ) -> Tuple[List[Dict[str, str]], Optional[Tuple[str, int, int]], Dict[str, Any]]:
        anomalies: List[Dict[str, str]] = []
        udh_info = dissect_udh(user_data) if udhi == 1 else {
            'present': False, 'valid': True, 'udhl': 0, 'ies': [],
            'payload_after': b'', 'anomalies': []
        }
        csms_info: Optional[Tuple[str, int, int]] = None
        clean_ascii = lambda b: all(32 <= x <= 126 for x in b) and len(b) > 0

        if udhi == 1 and udh_info.get('valid'):
            for ie in udh_info['ies']:
                iei = ie['iei']
                ied = ie['ied']
                iedl = ie['iedl']

                # V1/V2: concatenación (IEI 0x00: ref 8-bit; IEI 0x08: ref 16-bit)
                if iei in (0x00, 0x08):
                    valid_ie = True
                    if iei == 0x08:
                        if iedl != 4:
                            valid_ie = False
                        else:
                            ref_bytes = ied[0:2]
                            total = ied[2]
                            seq = ied[3]
                    else:
                        if iedl != 3:
                            valid_ie = False
                        else:
                            ref_bytes = ied[0:1]
                            total = ied[1]
                            seq = ied[2]

                    if valid_ie and total > 0 and seq > 0 and seq <= total:
                        ref_hex = ref_bytes.hex()
                        csms_info = (ref_hex, total, seq)
                        if total == 1 and seq == 1:
                            _add_anomaly(anomalies,
                                         "V1 · Single Text SMS (Abuso de UDH en SMS Único)",
                                         "ALTO (Canal Encubierto Confirmado en Referencia)",
                                         f"UDH de CSMS presente en SMS de 1 solo fragmento (total=1, seq=1). Campo referencia oculto: 0x{ref_hex}")
                        elif total > 1 and clean_ascii(ref_bytes):
                            ascii_val = ref_bytes.decode('ascii', errors='ignore')
                            _add_anomaly(anomalies,
                                         "V2 · CSMS Reference Number (Texto ASCII Oculto)",
                                         "ALTO (Canal Encubierto en CSMS)",
                                         f"Fragmento {seq}/{total} de CSMS lleva referencia con texto ASCII oculto: '{ascii_val}' (0x{ref_hex})")

                # iMelody (V4): IEI 0x0C EMS Sound / iMelody Object
                if iei == 0x0C:
                    footer_idx = ied.find(b"END:IMELODY")
                    if footer_idx != -1:
                        end_pos = footer_idx + len(b"END:IMELODY")
                        trailing = ied[end_pos:]
                        if trailing:
                            _add_anomaly(anomalies,
                                         "V4 · Melodious Sound (Padding tras END:IMELODY en IEI 0x0C)",
                                         "CRÍTICO (Máxima Capacidad de Canal Encubierto)",
                                         f"Detectados {len(trailing)} bytes ocultos tras el footer iMelody dentro del IEI 0x0C: 0x{trailing.hex()}")

            # iMelody (V4): datos ocultos tras END:IMELODY en la carga posterior al UDH
            payload_after_udh = udh_info['payload_after']
            if payload_after_udh:
                footer_idx = payload_after_udh.find(b"END:IMELODY")
                if footer_idx != -1:
                    end_pos = footer_idx + len(b"END:IMELODY")
                    trailing = payload_after_udh[end_pos:]
                    if trailing:
                        _add_anomaly(anomalies,
                                     "V4 · Melodious Sound (Padding tras END:IMELODY)",
                                     "CRÍTICO (Máxima Capacidad de Canal Encubierto)",
                                     f"Detectados {len(trailing)} bytes ocultos tras el footer iMelody en Carga Útil post-UDH: 0x{trailing.hex()}")

        return anomalies, csms_info, udh_info

    @staticmethod
    def _expected_ud_bytes(dcs: int, udl: int) -> int:
        info = classify_dcs(dcs)
        if info['compressed']:
            return udl
        if info['codec'] == '7bit':
            return (udl * 7 + 7) // 8
        return udl

    def _decode_benign(self, codec: str, compressed: bool, user_data: bytes,
                       udl: int, udhi: int, udh_info: Optional[Dict[str, Any]]) -> str:
        if compressed:
            return ""
        payload = user_data
        if udhi == 1 and udh_info and udh_info.get('valid'):
            payload = udh_info['payload_after']
        if codec == '7bit':
            if udhi == 1 and udh_info and udh_info.get('valid'):
                udh_bits = (1 + udh_info['udhl']) * 8
                udh_septets = (udh_bits + 6) // 7
                fill_bits = udh_septets * 7 - udh_bits
                septets = max(0, udl - udh_septets)
                return decode_gsm7_septets(payload, septets, fill_bits)
            return decode_gsm7_septets(user_data, max(0, udl), 0)
        if codec == '8bit':
            return payload.decode('latin-1', errors='replace')
        if codec == 'ucs2':
            return decode_ucs2(payload)
        return ""

    def _analyze_tpdu(self, raw: bytes, start: int, smsc_info: str,
                      packet_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        idx = start
        if idx >= len(raw):
            return ({"error": "PDU truncada tras cabecera SMSC"}, None)
        first_octet = raw[idx]
        idx += 1
        mti = first_octet & 0x03
        udhi = (first_octet >> 6) & 0x01
        srr_sri_flag = (first_octet >> 5) & 0x01
        vpf = (first_octet >> 3) & 0x03

        if mti == 1:
            msg_type = "SMS-SUBMIT"
        elif mti == 0:
            msg_type = "SMS-DELIVER"
        elif mti == 2:
            msg_type = "SMS-STATUS-REPORT"
        else:
            return ({"error": f"Tipo de mensaje MTI={mti} reservado/no soportado"}, None)

        mr = None
        sender = ""
        recipient = ""
        mms = None
        try:
            if mti == 1:
                if idx >= len(raw):
                    return ({"error": "PDU truncada en MR (SMS-SUBMIT)"}, None)
                mr = raw[idx]
                idx += 1
                recipient, idx, _ = self.parse_bcd_address(raw, idx)
            elif mti == 0:
                sender, idx, _ = self.parse_bcd_address(raw, idx)
            else:
                if idx >= len(raw):
                    return ({"error": "PDU truncada en MR (SMS-STATUS-REPORT)"}, None)
                mr = raw[idx]
                idx += 1
                mms = srr_sri_flag  # En STATUS-REPORT el bit 5 es TP-MMS
                recipient, idx, _ = self.parse_bcd_address(raw, idx)
        except ValueError as e:
            return ({"error": f"Error al parsear dirección PDU: {e}"}, None)

        anomalies: List[Dict[str, str]] = []
        pid = 0
        dcs = 0
        udl = 0
        user_data = b""
        exact_length = True
        length_ok = True
        csms_info: Optional[Tuple[str, int, int]] = None
        udh_info: Optional[Dict[str, Any]] = None

        if mti in (0, 1):
            if idx + 2 > len(raw):
                return ({"error": "PDU truncada antes de PID/DCS"}, None)
            pid = raw[idx]
            dcs = raw[idx + 1]
            idx += 2

            if mti == 0:
                if idx + 7 > len(raw):
                    return ({"error": "PDU truncada en Timestamp SCTS"}, None)
                idx += 7
            else:
                if vpf == 2:
                    if idx + 1 > len(raw):
                        return ({"error": "PDU truncada en VP Relativo"}, None)
                    idx += 1
                elif vpf in (1, 3):
                    if idx + 7 > len(raw):
                        return ({"error": "PDU truncada en VP Absoluto"}, None)
                    idx += 7

            if idx >= len(raw):
                return ({"error": "PDU truncada antes de UDL"}, None)
            udl = raw[idx]
            idx += 1
            expected = self._expected_ud_bytes(dcs, udl)
            actual = len(raw) - idx
            user_data = raw[idx:idx + expected]
            if actual != expected:
                length_ok = False
            exact_length = (actual == expected)

        else:  # SMS-STATUS-REPORT
            if idx + 15 > len(raw):
                return ({"error": "PDU truncada en campos obligatorios SCTS/DT/ST de STATUS-REPORT"}, None)
            idx += 15  # SCTS (7) + DT (7) + ST (1)
            has_pid = has_dcs = has_udl = False
            if idx < len(raw):
                tp_pi = raw[idx]
                idx += 1
                has_pid = (tp_pi & 0x01) != 0
                has_dcs = (tp_pi & 0x02) != 0
                has_udl = (tp_pi & 0x04) != 0
                if has_pid:
                    if idx >= len(raw):
                        return ({"error": "PDU truncada en TP-PID opcional de STATUS-REPORT"}, None)
                    pid = raw[idx]
                    idx += 1
                if has_dcs:
                    if idx >= len(raw):
                        return ({"error": "PDU truncada en TP-DCS opcional de STATUS-REPORT"}, None)
                    dcs = raw[idx]
                    idx += 1
                if has_udl:
                    if idx >= len(raw):
                        return ({"error": "PDU truncada en TP-UDL opcional de STATUS-REPORT"}, None)
                    udl = raw[idx]
                    idx += 1
            else:
                # Sin TP-PI: no hay campos opcionales.
                has_udl = False

            if has_udl:
                expected = self._expected_ud_bytes(dcs, udl)
                actual = len(raw) - idx
                user_data = raw[idx:idx + expected]
                if actual != expected:
                    length_ok = False
                exact_length = (actual == expected)
            else:
                if idx < len(raw):
                    length_ok = False
                exact_length = (idx == len(raw))

        # Semántica UDH: V1/V2 e iMelody (V4)
        sem_anoms, csms_info, udh_info = self._inspect_semantics(
            pid, dcs, udhi, user_data, msg_type, mti, packet_id)
        anomalies.extend(sem_anoms)

        dcs_cls = classify_dcs(dcs)
        benign_text = self._decode_benign(
            dcs_cls['codec'], dcs_cls['compressed'], user_data, udl, udhi, udh_info)

        result: Dict[str, Any] = {
            "packet_id": packet_id,
            "type": msg_type,
            "smsc": smsc_info if smsc_info else "N/A",
            "sender": sender,
            "recipient": recipient,
            "mr": mr,
            "udhi": udhi,
            "srr_sri": srr_sri_flag if mti in (0, 1) else None,
            "mms": mms,
            "pid": f"0x{pid:02X}",
            "dcs": f"0x{dcs:02X}",
            "dcs_codec": dcs_cls['codec'],
            "udl": udl,
            "user_data_hex": user_data.hex(),
            "user_data": user_data,
            "udh": udh_info,
            "csms_info": csms_info,
            "benign_text": benign_text,
            "anomalies": anomalies,
            "_exact_length": exact_length,
            "_length_ok": length_ok,
        }
        state = {
            "sender": sender,
            "recipient": recipient,
            "dcs": dcs,
            "srr_flag": (srr_sri_flag if mti in (0, 1) else None),
            "msg_type": msg_type,
            "csms_info": csms_info,
        }
        return (result, state)

    def analyze_pdu_bytes(self, raw: bytes, packet_id: str = "PDU") -> Dict[str, Any]:
        if len(raw) < 3:
            return {"error": "PDU demasiado corta (menos de 3 bytes)"}

        candidates: List[Tuple[int, str, bool]] = []
        prefix = parse_smsc_prefix(raw, 0)
        if self.smsc_mode in ("auto", "yes") and prefix is not None:
            next_idx, _addr, desc = prefix
            candidates.append((next_idx, desc, True))
        if self.smsc_mode in ("auto", "no"):
            candidates.append((0, "N/A", False))

        if not candidates:
            if self.smsc_mode == "yes":
                return {"error": "Prefijo SMSC inválido o ausente"}
            return {"error": "PDU sin candidato de parseo válido"}

        successes: List[Tuple[Tuple[int, int, int], Dict[str, Any], Dict[str, Any]]] = []
        errors: List[str] = []
        for start, smsc_info, is_prefix in candidates:
            res, state = self._analyze_tpdu(raw, start, smsc_info, packet_id)
            if res is None or "error" in res:
                if res and "error" in res:
                    errors.append(res["error"])
                continue
            score = (
                1 if res.get("_exact_length") else 0,
                1 if res.get("_length_ok") else 0,
                1 if is_prefix else 0,
            )
            successes.append((score, res, state or {}))

        if not successes:
            msg = errors[0] if errors else "No se pudo interpretar la PDU"
            return {"error": msg}

        successes.sort(key=lambda item: item[0], reverse=True)
        _score, result, state = successes[0]
        result.pop("_exact_length", None)
        result.pop("_length_ok", None)

        self.stateful_analyzer.register_message(
            state.get("sender", ""), state.get("recipient", ""),
            state.get("dcs", 0), state.get("srr_flag"),
            state.get("msg_type", result.get("type", "")),
            state.get("csms_info"), packet_id)
        self.anomalies_found.extend(result["anomalies"])
        return result

    def analyze_pdu_hex(self, pdu_hex: str, packet_id: str = "PDU") -> Dict[str, Any]:
        cleaned = re.sub(r'[\s:,\-]', '', pdu_hex or '')
        if not cleaned:
            return {"error": "PDU hexadecimal vacía"}
        if not re.fullmatch(r'[0-9A-Fa-f]+', cleaned):
            return {"error": f"Cadena hexadecimal inválida: '{pdu_hex}'"}
        if len(cleaned) % 2:
            return {"error": f"Cadena hexadecimal de longitud impar: '{pdu_hex}'"}
        if len(cleaned) < 6:
            return {"error": f"PDU demasiado corta ('{pdu_hex}')"}
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError:
            return {"error": f"Cadena hexadecimal inválida: '{pdu_hex}'"}
        return self.analyze_pdu_bytes(raw, packet_id)

    def analyze_smpp_message(self, parsed: Dict[str, Any], packet_id: str = "SMPP") -> Dict[str, Any]:
        """Analiza un submit_sm/deliver_sm SMPP ya parseado con la misma lógica."""
        msg_type = parsed.get("type", "SMS-SUBMIT")
        mti = 1 if msg_type == "SMS-SUBMIT" else 0
        sender = parsed.get("sender", "") or ""
        recipient = parsed.get("recipient", "") or ""
        dcs = int(parsed.get("dcs", 0))
        pid = int(parsed.get("pid", 0))
        udhi = int(parsed.get("udhi", 0))
        srr = parsed.get("srr")
        short_message = parsed.get("short_message", b"") or b""

        anomalies, csms_info, udh_info = self._inspect_semantics(
            pid, dcs, udhi, short_message, msg_type, mti, packet_id)
        dcs_cls = classify_dcs(dcs)
        udl = len(short_message)
        benign_text = self._decode_benign(
            dcs_cls['codec'], dcs_cls['compressed'], short_message, udl, udhi, udh_info)
        srr_flag = int(srr) if (srr is not None and mti in (0, 1)) else None
        result: Dict[str, Any] = {
            "packet_id": packet_id,
            "type": msg_type,
            "transport": "SMPP",
            "smsc": "N/A (SMPP)",
            "sender": sender,
            "recipient": recipient,
            "mr": None,
            "udhi": udhi,
            "srr_sri": srr_flag,
            "mms": None,
            "pid": f"0x{pid:02X}",
            "dcs": f"0x{dcs:02X}",
            "dcs_codec": dcs_cls['codec'],
            "udl": udl,
            "user_data_hex": short_message.hex(),
            "user_data": short_message,
            "udh": udh_info,
            "csms_info": csms_info,
            "benign_text": benign_text,
            "anomalies": anomalies,
        }
        self.stateful_analyzer.register_message(
            sender, recipient, dcs, srr_flag, msg_type, csms_info, packet_id)
        self.anomalies_found.extend(anomalies)
        return result

    def finalize_correlation(self) -> List[Dict[str, Any]]:
        correlated = self.stateful_analyzer.evaluate_correlations()
        self.anomalies_found.extend(correlated)
        return correlated


def _is_severe_risk(risk: str) -> bool:
    return risk.startswith("ALTO") or risk.startswith("CRÍTICO")


def run_self_tests() -> bool:
    print("[*] Ejecutando suite de pruebas de detección V1/V2/iMelody...")
    detector = SMSAnomalyDetector(smsc_mode="auto")

    test_vectors = [
        ("V1 Single Text", "0041000B914306103254F6000019060804112F0101EDB27B1E569741E432082EAF97C561", "V1 · Single Text SMS"),
        ("V2 CSMS Reference", "0041000B914306103254F60000100608044F4B0201EDB27B1E569741", "V2 · CSMS Reference Number"),
        ("iMelody Padding (V4)", "0051000B914306103254F600040011020500454E443A494D454C4F445941424344", "V4 · Melodious Sound"),
    ]

    all_passed = True
    for name, pdu_hex, expected_vector in test_vectors:
        res = detector.analyze_pdu_hex(pdu_hex, name)
        found = any(expected_vector in a["vector"] for a in res.get("anomalies", []))
        if found:
            print(f"  [OK] Test '{name}': Detectado correctamente.")
        else:
            print(f"  [FAIL] Test '{name}': No se detectó la anomalía esperada '{expected_vector}' ({res}).")
            all_passed = False

    return all_passed


def _escape_bytes(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02X}" for b in data)


def parse_bcd_address(raw: bytes, start_idx: int) -> Tuple[str, int]:
    """Compatibilidad: parsea una dirección BCD tipo TP-OA/TP-DA."""
    det = SMSAnomalyDetector()
    addr, next_idx, _toa = det.parse_bcd_address(raw, start_idx)
    return addr, next_idx


def parse_pcap_packets(filepath: str) -> List[Tuple[str, Any]]:
    """Compatibilidad: extrae PDUs/mensajes SMPP de PCAP/PCAPNG."""
    return parse_pcap_stream(filepath)


class CovertPayloadExtractor:
    def __init__(self, smsc_mode: str = "auto"):
        self.detector = SMSAnomalyDetector(smsc_mode=smsc_mode)

    def extract_from_pdu(self, raw_pdu: bytes, packet_name: str = "PDU") -> Dict[str, Any]:
        """Analiza una PDU cruda y devuelve la información extraída."""
        res = self.detector.analyze_pdu_bytes(raw_pdu, packet_name)
        return self.build_info(res, packet_name)

    def extract_from_smpp(self, parsed: Dict[str, Any], packet_name: str = "SMPP") -> Dict[str, Any]:
        res = self.detector.analyze_smpp_message(parsed, packet_name)
        return self.build_info(res, packet_name)

    def build_info(self, res: Dict[str, Any], packet_name: Optional[str] = None) -> Dict[str, Any]:
        if "error" in res:
            return {"error": res["error"]}
        packet_name = packet_name or res.get("packet_id", "PDU")
        sender = res.get("sender") or ""
        recipient = res.get("recipient") or ""
        address = sender if sender else (recipient if recipient else "N/A")
        anomalies: List[Dict[str, str]] = res.get("anomalies", [])
        udh = res.get("udh") or {}
        ies = udh.get("ies", []) if udh.get("valid") else []
        payload_after_udh = udh.get("payload_after", b"") if udh.get("valid") else b""
        csms = res.get("csms_info")

        info: Dict[str, Any] = {
            "packet": packet_name,
            "type": res.get("type", "DESCONOCIDO"),
            "address": address,
            "sender": sender,
            "recipient": recipient,
            "pid": res.get("pid", "0x00"),
            "dcs": res.get("dcs", "0x00"),
            "udl": res.get("udl", 0),
            "vector": "Sin anomalía detectada",
            "covert_payload_hex": "",
            "covert_payload_ascii": "",
            "mechanism": "",
            "benign_text": res.get("benign_text", "") or "",
            "anomalies": anomalies,
        }

        # Prioridad para el vector principal: iMelody (V4) > V2 > V1.
        def find_anomaly(prefix: str, contains: Optional[str] = None) -> Optional[Dict[str, str]]:
            for a in anomalies:
                if a.get("vector", "").startswith(prefix):
                    if contains is None or contains in a["vector"]:
                        return a
            return None

        def concat_ie() -> Optional[Dict[str, Any]]:
            for ie in ies:
                if ie["iei"] == 0x08 and ie["iedl"] == 4:
                    return ie
                if ie["iei"] == 0x00 and ie["iedl"] == 3:
                    return ie
            return None

        v4_iei = find_anomaly("V4", "IEI 0x0C")
        v4_post = find_anomaly("V4", "post-UDH")
        v4_any = v4_iei or v4_post or find_anomaly("V4")
        v2 = find_anomaly("V2")
        v1 = find_anomaly("V1")

        if v4_any:
            hidden = b""
            iei_0c = None
            for ie in ies:
                if ie["iei"] == 0x0C and b"END:IMELODY" in ie["ied"]:
                    footer_idx = ie["ied"].find(b"END:IMELODY")
                    iei_0c = ie["ied"][footer_idx + len(b"END:IMELODY"):]
                    break
            if "IEI 0x0C" in v4_any.get("vector", "") and iei_0c is not None:
                hidden = iei_0c
            else:
                footer_idx = payload_after_udh.find(b"END:IMELODY")
                if footer_idx != -1:
                    hidden = payload_after_udh[footer_idx + len(b"END:IMELODY"):]
                elif iei_0c:
                    hidden = iei_0c
            info["vector"] = v4_any["vector"]
            info["covert_payload_hex"] = hidden.hex().upper()
            info["covert_payload_ascii"] = _escape_bytes(hidden)
            info["mechanism"] = (
                f"Incrustados {len(hidden)} bytes de datos ocultos tras el pie de página "
                f"iMelody 'END:IMELODY' ({v4_any.get('details', '')})."
            )
        elif v2:
            ie = concat_ie()
            ref_bytes = b""
            total = seq = 0
            if ie is not None:
                if ie["iei"] == 0x08:
                    ref_bytes, total, seq = ie["ied"][0:2], ie["ied"][2], ie["ied"][3]
                else:
                    ref_bytes, total, seq = ie["ied"][0:1], ie["ied"][1], ie["ied"][2]
            elif csms:
                ref_hex, total, seq = csms
                try:
                    ref_bytes = bytes.fromhex(ref_hex)
                except Exception:
                    ref_bytes = b""
            ref_hex = ref_bytes.hex().upper()
            ascii_val = ref_bytes.decode('ascii', errors='ignore')
            info["vector"] = v2["vector"]
            info["covert_payload_hex"] = ref_hex
            info["covert_payload_ascii"] = ascii_val
            info["mechanism"] = (
                f"Incrustada cadena ASCII '{ascii_val}' en el número de referencia "
                f"del fragmento {seq}/{total} del CSMS."
            )
        elif v1:
            ie = concat_ie()
            ref_bytes = b""
            if ie is not None:
                ref_bytes = ie["ied"][0:1] if ie["iei"] == 0x00 else ie["ied"][0:2]
            elif csms:
                try:
                    ref_bytes = bytes.fromhex(csms[0])
                except Exception:
                    ref_bytes = b""
            info["vector"] = v1["vector"]
            info["covert_payload_hex"] = ref_bytes.hex().upper()
            info["covert_payload_ascii"] = _escape_bytes(ref_bytes)
            info["mechanism"] = (
                f"Incrustados {len(ref_bytes)} bytes secretos en el campo Reference Number "
                "del UDH (total=1, seq=1)."
            )

        return info


def _fmt_hex(value: str) -> str:
    if not value:
        return "N/A"
    value = value.strip()
    if value.upper().startswith("N/A"):
        return "N/A"
    return value if value.lower().startswith("0x") else f"0x{value}"


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DOCX = ROOT / "docs" / "SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx"

REF_TEXT = "mensaje de prueba"
REF_SEPTETS = bytes.fromhex(
    "6D 65 6E 73 61 6A 65 20 64 65 20 70 72 75 65 62 61"
)
REF_PACKED_7BIT = "ED B2 7B 1E 56 97 41 E4 32 08 2E AF 97 C5 61"
FRAG1_PACKED = "ED B2 7B 1E 56 97 41"
FRAG2_PACKED = "E4 32 08 2E AF 97 C5 61"
REF_ASCII = "6D 65 6E 73 61 6A 65 20 64 65 20 70 72 75 65 62 61"
REF_UCS2 = (
    "00 6D 00 65 00 6E 00 73 00 61 00 6A 00 65 00 20 "
    "00 64 00 65 00 20 00 70 00 72 00 75 00 65 00 62 00 61"
)
GPS_HEX = "62 21 51 21 43 65 80"


def extract_paragraphs(path: Path) -> list[str]:
    with zipfile.ZipFile(path) as zf:
        xml = zf.read("word/document.xml").decode("utf-8")
    out: list[str] = []
    for raw in re.findall(r"<w:p[ >].*?</w:p>", xml, re.S):
        text = "".join(
            re.findall(r"<w:t(?:\s[^>]*)?>(.*?)</w:t>", raw, re.S)
        )
        text = html.unescape(text).strip()
        if text:
            out.append(text)
    return out


def parse_annex_a(paras: list[str]) -> list[tuple[str, list[str], str]]:
    starts = [i for i, line in enumerate(paras) if line.startswith("Anexo A")]
    ends = [i for i, line in enumerate(paras) if line.startswith("Anexo B")]
    if not starts or not ends:
        raise SystemExit("ERROR: no se encontraron los anexos A/B en el documento")
    rows = paras[starts[-1] : ends[-1]]
    cases: list[tuple[str, list[str], str]] = []
    i = 0
    while i < len(rows):
        if (
            i + 2 < len(rows)
            and re.fullmatch(r"(?:[0-9A-Fa-f]{2} )+[0-9A-Fa-f]{2}", rows[i + 1])
            and re.fullmatch(r"\d+|—", rows[i + 2])
        ):
            cases.append((rows[i], rows[i + 1].split(), rows[i + 2]))
            i += 3
        else:
            i += 1
    return cases


def pack_septets(septets: bytes) -> str:
    acc = 0
    nbits = 0
    out: list[int] = []
    for s in septets:
        acc |= s << nbits
        nbits += 7
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return " ".join(f"{b:02X}" for b in out)


def decode_scts(hex_bytes: str) -> str:
    b = bytes.fromhex(hex_bytes)
    # Each octet carries two BCD digits: low nibble first, high nibble second.
    digits = "".join(f"{x & 0x0F}{x >> 4}" for x in b[:6])
    year, month, day, hour, minute, second = (
        int(digits[i : i + 2]) for i in range(0, 12, 2)
    )
    tz_low = b[6] & 0x0F
    tz_high = (b[6] >> 4) & 0x0F
    sign = "-" if tz_low & 0x08 else "+"
    tz_q = (tz_low & 0x07) * 10 + tz_high
    tz_h, tz_m = divmod(tz_q * 15, 60)
    return (
        f"20{year:02d}-{month:02d}-{day:02d} "
        f"{hour:02d}:{minute:02d}:{second:02d} {sign}{tz_h:02d}:{tz_m:02d}"
    )


def _cli_detectar(args: argparse.Namespace) -> int:
    if not args.pdu and not args.file:
        print("[!] Debes indicar --file o --pdu.", file=sys.stderr)
        return 1

    detector = SMSAnomalyDetector(smsc_mode=args.smsc)

    if args.pdu:
        res = detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        if "error" in res:
            print(f"[!] Error al analizar la PDU: {res['error']}")
            return 1
        corr = detector.finalize_correlation()
        print("\n=== INFORME DE ANÁLISIS PDU ===")
        print(f"Tipo: {res.get('type')}, SMSC: {res.get('smsc')}, Emisor: {res.get('sender')}, Receptor: {res.get('recipient')}")
        print(f"TP-PID: {res.get('pid')}, TP-DCS: {res.get('dcs')}, UDL: {res.get('udl')}")
        all_anoms = list(res.get("anomalies", [])) + list(corr)
        if not all_anoms:
            print("[+] No se detectaron anomalías en la PDU.")
        for a in all_anoms:
            print(f"\n[!] ANOMALÍA DETECTADA: {a['vector']}")
            print(f"    Riesgo: {a['risk']}")
            print(f"    Detalle: {a['details']}")
        return 0

    print(f"[*] Analizando archivo de tráfico: {args.file}...")
    try:
        items = parse_pcap_stream(args.file)
        print(f"[*] Procesando {len(items)} tramas/stream extraídos...")
        analyzed_count = 0
        severe_anomalies_count = 0
        medium_anomalies_count = 0

        for p_id, item in items:
            if isinstance(item, dict):
                res = detector.analyze_smpp_message(item, p_id)
            else:
                res = detector.analyze_pdu_bytes(item, p_id)

            if "error" in res:
                print(f"[-] {p_id}: Error de parseo - {res['error']}")
                continue

            analyzed_count += 1
            anoms = res.get("anomalies", [])
            if anoms:
                print(f"\n[!] {p_id} -> Coincidencia PDU ({res['type']} PID:{res['pid']} DCS:{res['dcs']}):")
                for a in anoms:
                    if _is_severe_risk(a["risk"]):
                        severe_anomalies_count += 1
                    else:
                        medium_anomalies_count += 1
                    print(f"    - {a['vector']} [{a['risk']}]: {a['details']}")

        corr_anoms = detector.finalize_correlation()
        if corr_anoms:
            print("\n=== ANOMALÍAS DETECTADAS POR CORRELACIÓN DE FLUJO ===")
            for ca in corr_anoms:
                if _is_severe_risk(ca["risk"]):
                    severe_anomalies_count += 1
                else:
                    medium_anomalies_count += 1
                print(f"[!] {ca['pdu_id']} -> {ca['vector']} [{ca['risk']}]: {ca['details']}")

        print("\n=== RESUMEN DE ANÁLISIS ===")
        print(f"PDUs analizadas con éxito: {analyzed_count}")
        print(f"Anomalías totales registradas: {len(detector.anomalies_found)}")
        print(f"Anomalías de riesgo MEDIO: {medium_anomalies_count}")
        print(f"Anomalías de riesgo ALTO/CRÍTICO: {severe_anomalies_count}")

        return 2 if (severe_anomalies_count > 0 or medium_anomalies_count > 0) else 0
    except Exception as e:
        print(f"[!] Error crítico al procesar el archivo: {e}")
        return 1


def _cli_extraer(args: argparse.Namespace) -> int:
    extractor = CovertPayloadExtractor(smsc_mode=args.smsc)

    if args.pdu:
        print("=" * 75)
        print("      EXTRACTOR FORENSE DE CARGAS OCULTAS EN SMS / GSM (PDU)")
        print("=" * 75)
        res = extractor.detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        info = extractor.build_info(res, "PDU-CLI")
        if "error" in info:
            print(f"[-] PDU-CLI: Error - {info['error']}")
            return 1
        items = [("PDU-CLI", info)]
    else:
        try:
            pkts = parse_pcap_stream(args.file)
        except Exception as e:
            print(f"[!] Error al leer la captura: {e}")
            return 1
        print("=" * 75)
        print("      EXTRACTOR FORENSE DE CARGAS OCULTAS EN SMS / GSM (PCAP PDU)")
        print("=" * 75)
        print(f"[*] Archivo analizado: {args.file}")
        print(f"[*] Total de paquetes extraídos: {len(pkts)}\n")
        items = []
        for p_name, item in pkts:
            if isinstance(item, dict):
                res = extractor.detector.analyze_smpp_message(item, p_name)
            else:
                res = extractor.detector.analyze_pdu_bytes(item, p_name)
            info = extractor.build_info(res, p_name)
            if "error" in info:
                print(f"[-] {p_name}: Error - {info['error']}")
                continue
            items.append((p_name, info))

    for p_name, info in items:
        print("-" * 75)
        print(f"PACKET / PDU : {info['packet']} [{info['type']}] -> Destino/Origen: {info['address']}")
        print(f"VECTOR CANAL  : {info['vector']}")
        print(f"MECANISMO     : {info['mechanism']}")
        print(f"PAYLOAD HEX   : {_fmt_hex(info['covert_payload_hex'])}")
        print(f"PAYLOAD ASCII : '{info['covert_payload_ascii']}'")
        if info['benign_text']:
            print(f"TEXTO VISIBLE : \"{info['benign_text']}\"")
        print("-" * 75 + "\n")

    corr = extractor.detector.finalize_correlation()
    if corr:
        print("=" * 75)
        print("      ANOMALÍAS POR CORRELACIÓN DE FLUJO (V2)")
        print("=" * 75)
        for ca in corr:
            print(f"- {ca['pdu_id']} -> {ca['vector']}")
            print(f"  Riesgo : {ca['risk']}")
            print(f"  Detalle: {ca['details']}\n")
    return 0


def _cli_validar(args: argparse.Namespace) -> int:
    if not args.docx.exists():
        print(f"ERROR: no existe {args.docx}", file=sys.stderr)
        return 2

    paras = extract_paragraphs(args.docx)
    full_text = "\n".join(paras)
    errors: list[str] = []

    packed = pack_septets(REF_SEPTETS)
    if packed != REF_PACKED_7BIT:
        errors.append(f"empaquetado 7-bit inesperado: {packed}")
    if REF_PACKED_7BIT not in full_text:
        errors.append("falta la codificación 7-bit de «mensaje de prueba»")
    if FRAG1_PACKED not in full_text or FRAG2_PACKED not in full_text:
        errors.append("faltan los fragmentos 7-bit de V2")
    if pack_septets(REF_SEPTETS[:8]) != FRAG1_PACKED:
        errors.append("fragmento 1 de V2 no coincide")
    if pack_septets(REF_SEPTETS[8:]) != FRAG2_PACKED:
        errors.append("fragmento 2 de V2 no coincide")
    if REF_ASCII not in full_text:
        errors.append("falta la codificación ASCII 8-bit de referencia")
    if REF_UCS2 not in full_text:
        errors.append("falta la codificación UCS-2 de referencia")

    cases = parse_annex_a(paras)
    if not cases:
        errors.append("no se encontraron PDUs en el Anexo A")
    checked = 0
    for label, pdu, stated in cases:
        total = len(pdu)
        prefix = 1 if pdu[0] == "00" else 1 + int(pdu[0], 16)
        tpdu = total - prefix
        if stated.isdigit():
            checked += 1
            if int(stated) != tpdu:
                errors.append(
                    f"{label}: AT+CMGS={stated} pero la TPDU mide {tpdu} bytes"
                )

    scts = decode_scts(GPS_HEX)
    if scts != "2026-12-15 12:34:56 +02:00":
        errors.append(f"TP-SCTS decodifica como {scts}")
    if "2026-12-15 12:34:56 +02:00" not in full_text:
        errors.append("no aparece la marca TP-SCTS esperada en el documento")

    if errors:
        print("FALLOS:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(cases)} PDUs del Anexo A revisadas "
        f"({checked} con AT+CMGS), longitudes coherentes; "
        "codificaciones de referencia y TP-SCTS verificados."
    )
    return 0


def _cli_autotest(_args: argparse.Namespace) -> int:
    return 0 if run_self_tests() else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sms_main_anomaly_detector.py",
        description="Sistema único de análisis forense de canales ocultos SMS/GSM (V1, V2 e iMelody).",
        epilog=(
            "Ejemplos:\n"
            "  python scripts/sms_main_anomaly_detector.py detectar --file capturas/captura_anomalias_sms.pcap\n"
            "  python scripts/sms_main_anomaly_detector.py detectar --pdu \"0041...\"\n"
            "  python scripts/sms_main_anomaly_detector.py extraer --file capturas/captura_imelody_v4.pcap\n"
            "  python scripts/sms_main_anomaly_detector.py validar\n"
            "  python scripts/sms_main_anomaly_detector.py autotest"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_det = sub.add_parser("detectar", help="analizar una captura o PDU hexadecimal")
    p_det.add_argument("--file", "-f", help="Ruta al archivo .pcap, .pcapng o .txt con PDUs Hex")
    p_det.add_argument("--pdu", "-p", help="Cadena PDU hexadecimal individual")
    p_det.add_argument("--smsc", choices=["auto", "yes", "no"], default="auto",
                       help="Modo de prefijo SMSC (auto, yes, no)")
    p_det.set_defaults(handler=_cli_detectar)

    p_ext = sub.add_parser("extraer", help="extraer payloads ocultos de una captura o PDU")
    default_pcap = Path(__file__).resolve().parents[1] / "capturas" / "captura_anomalias_sms.pcap"
    p_ext.add_argument("--file", "-f", default=str(default_pcap),
                       help="Ruta al archivo PCAP/PCAPNG")
    p_ext.add_argument("--pdu", "-p", help="PDU hexadecimal individual (opcional)")
    p_ext.add_argument("--smsc", choices=["auto", "yes", "no"], default="auto",
                       help="Modo de prefijo SMSC para --pdu (auto, yes, no)")
    p_ext.set_defaults(handler=_cli_extraer)

    p_val = sub.add_parser("validar", help="validar las PDUs del DOCX técnico")
    p_val.add_argument("--docx", type=Path, default=DEFAULT_DOCX,
                       help="Ruta al documento técnico .docx")
    p_val.set_defaults(handler=_cli_validar)

    p_test = sub.add_parser("autotest", help="ejecutar las pruebas internas del detector")
    p_test.set_defaults(handler=_cli_autotest)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
