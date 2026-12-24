#!/usr/bin/env python3
"""
Sistema único de extracción forense de anomalías SMS/GSM.

Reúne el parser de PDUs/SMPP/capturas, el detector de anomalías V1, V4
(iMelody), A1, A2, A3, A7, A8, C2 y C4 y el extractor de payloads ocultos.

Subcomando:
  extraer   Extrae los payloads ocultos de una carpeta, archivo o PDU.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime
import multiprocessing
import os
import re
import struct
import sys
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from queue import Empty
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import sms_cli_common as common

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

if hasattr(sys.stderr, 'reconfigure'):
    try:
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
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
                 details: str) -> None:
    anomalies.append({"vector": vector, "details": details})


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


def _read_exact(fh, size: int) -> Optional[bytes]:
    """Lee exactamente size bytes o devuelve None si el archivo termina antes."""
    if size < 0:
        return None
    if size == 0:
        return b""
    data = fh.read(size)
    return data if len(data) == size else None


def iter_pcap_stream(
    filepath: str,
    progress_callback: Optional[Callable[[int, int], None]] = None,
    stats: Optional[Dict[str, int]] = None,
) -> Iterator[Tuple[str, Any]]:
    """Genera PDUs y mensajes SMPP/SMS de un PCAP/PCAPNG o volcado hexadecimal.

    La lectura es incremental: no carga el archivo completo en memoria y solo
    emite los mensajes SMS/GSMTAP/SMPP/MAP/RP encontrados, paquete a paquete.
    Si se pasa ``progress_callback(bytes_leidos, bytes_totales)`` se invoca
    unas cinco veces por segundo como máximo y al terminar. Si se pasa
    ``stats``, se actualizan contadores (packets_read, sms_candidates).
    """
    with open(filepath, 'rb') as f:
        file_size = os.fstat(f.fileno()).st_size
        last_report = 0.0
        # Estado de reensamblado SCTP por archivo (fragmentos DATA B/E).
        sctp_reassembly: Dict[Any, Any] = {}

        def report_progress(current: int, force: bool = False) -> None:
            nonlocal last_report
            if progress_callback is None:
                return
            now = time.monotonic()
            if not force and last_report and now - last_report < 0.2:
                return
            last_report = now
            try:
                progress_callback(current, file_size)
            except Exception:
                pass

        magic = f.read(4)
        if len(magic) < 4:
            return
        report_progress(0, force=True)

        classic_magics = {
            b'\xd4\xc3\xb2\xa1': '<',
            b'\xa1\xb2\xc3\xd4': '>',
            b'\x4d\x3c\xb2\xa1': '<',  # nanosegundos, little-endian
            b'\xa1\xb2\x3c\x4d': '>',  # nanosegundos, big-endian
        }
        if magic in classic_magics:
            rest = _read_exact(f, 20)
            if rest is None:
                return
            endian = classic_magics[magic]
            network_type = struct.unpack(endian + 'I', rest[16:20])[0]
            offset = 24
            pkt_cnt = 0
            while offset + 16 <= file_size:
                header = _read_exact(f, 16)
                if header is None:
                    break
                offset += 16
                _ts_sec, _ts_frac, incl_len, _orig_len = struct.unpack(
                    endian + 'IIII', header)
                if incl_len <= 0 or incl_len > file_size - offset:
                    break
                pkt_payload = _read_exact(f, incl_len)
                if pkt_payload is None:
                    break
                offset += incl_len
                pkt_cnt += 1
                if stats is not None:
                    stats["packets_read"] = stats.get("packets_read", 0) + 1
                report_progress(offset)
                for item in extract_sms_from_raw_packet(
                        pkt_cnt, network_type, pkt_payload, sctp_reassembly):
                    if stats is not None:
                        stats["sms_candidates"] = stats.get("sms_candidates", 0) + 1
                    yield item
            report_progress(offset, force=True)
            return

        if magic != b'\x0a\x0d\x0d\x0a':  # Volcado textual de PDUs hexadecimales
            f.seek(0)
            match_index = 0
            bytes_read = 0
            for raw_line in f:
                bytes_read += len(raw_line)
                report_progress(bytes_read)
                hex_text = raw_line.decode('ascii', errors='ignore')
                for match in re.findall(r'([0-9A-Fa-f]{20,})', hex_text):
                    match_index += 1
                    try:
                        if stats is not None:
                            stats["packets_read"] = stats.get("packets_read", 0) + 1
                            stats["sms_candidates"] = stats.get("sms_candidates", 0) + 1
                        yield (f"Hex Stream #{match_index}", bytes.fromhex(match))
                    except Exception:
                        pass
            report_progress(bytes_read, force=True)
            return

        # PCAPNG: leer bloque a bloque sin cargar el archivo completo.
        pkt_cnt = 0
        endian = '<'
        link_types: List[int] = []
        offset = 4  # ya se leyó el tipo del primer bloque
        block_type_raw = magic
        first_block = True
        while True:
            if not first_block:
                block_type_raw = f.read(4)
                if len(block_type_raw) < 4:
                    break
                offset += 4
            first_block = False

            if block_type_raw == b'\x0a\x0d\x0d\x0a':  # Section Header Block
                head = _read_exact(f, 8)
                if head is None:
                    break
                offset += 8
                bom = head[4:8]
                if bom == b'\x1a\x2b\x3c\x4d':
                    endian = '>'
                elif bom == b'\x4d\x3c\x2b\x1a':
                    endian = '<'
                else:
                    break
                block_type = 0x0A0D0D0A
                block_len = struct.unpack(endian + 'I', head[0:4])[0]
                if block_len < 12 or block_len - 12 > file_size - offset:
                    break
                rest = _read_exact(f, block_len - 12)
                if rest is None:
                    break
                offset += block_len - 12
                link_types = []
                report_progress(offset)
                continue

            length_raw = _read_exact(f, 4)
            if length_raw is None:
                break
            offset += 4
            block_type, block_len = struct.unpack(
                endian + 'II', block_type_raw + length_raw)
            if block_len < 12 or block_len - 8 > file_size - offset:
                break
            rest = _read_exact(f, block_len - 8)
            if rest is None:
                break
            offset += block_len - 8
            report_progress(offset)
            body = rest[:-4]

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
                        if stats is not None:
                            stats["packets_read"] = stats.get("packets_read", 0) + 1
                        for item in extract_sms_from_raw_packet(
                                pkt_cnt, link, pkt_data, sctp_reassembly):
                            if stats is not None:
                                stats["sms_candidates"] = stats.get("sms_candidates", 0) + 1
                            yield item
            elif block_type == 0x00000003:  # Simple Packet Block
                if len(body) >= 4:
                    orig_len = struct.unpack(endian + 'I', body[0:4])[0]
                    pkt_data = body[4:4 + orig_len] if orig_len <= len(body) - 4 else body[4:]
                    link = link_types[0] if link_types else 1
                    pkt_cnt += 1
                    if stats is not None:
                        stats["packets_read"] = stats.get("packets_read", 0) + 1
                    for item in extract_sms_from_raw_packet(
                            pkt_cnt, link, pkt_data, sctp_reassembly):
                        if stats is not None:
                            stats["sms_candidates"] = stats.get("sms_candidates", 0) + 1
                        yield item
            elif block_type == 0x00000002:  # Obsolete Packet Block
                if len(body) >= 20:
                    interface_id = struct.unpack(endian + 'H', body[0:2])[0]
                    cap_len = struct.unpack(endian + 'I', body[12:16])[0]
                    if 20 + cap_len <= len(body):
                        pkt_data = body[20:20 + cap_len]
                        link = link_types[interface_id] if interface_id < len(link_types) else 1
                        pkt_cnt += 1
                        if stats is not None:
                            stats["packets_read"] = stats.get("packets_read", 0) + 1
                        for item in extract_sms_from_raw_packet(
                                pkt_cnt, link, pkt_data, sctp_reassembly):
                            if stats is not None:
                                stats["sms_candidates"] = stats.get("sms_candidates", 0) + 1
                            yield item
        report_progress(offset, force=True)


def parse_pcap_stream(filepath: str) -> List[Tuple[str, Any]]:
    """Compatibilidad: devuelve en una lista los elementos de iter_pcap_stream."""
    return list(iter_pcap_stream(filepath))


# ----------------------------------------------------------------------
# Señalización SS7/SIGTRAN (SCTP/M3UA/SCCP/TCAP/MAP) y DTAP/RP
# ----------------------------------------------------------------------

M3UA_PPID = 3
SGSAP_PPID = 0
SCTP_CHUNK_DATA = 0

# Operaciones MAP relacionadas con SMS (3GPP TS 29.002)
MAP_SMS_OPCODES = {
    44: "mt-forwardSM",
    45: "reportSM-DeliveryStatus",
    46: "mo-forwardSM",
    66: "readyForSM",
}


def _ber_read_length(data: bytes, idx: int) -> Tuple[Optional[int], int]:
    if idx >= len(data):
        return None, idx
    first = data[idx]
    idx += 1
    if first < 0x80:
        return first, idx
    n = first & 0x7F
    if n == 0 or n > 4 or idx + n > len(data):
        return None, idx
    length = int.from_bytes(data[idx:idx + n], "big")
    return length, idx + n


def _ber_read_tlv(data: bytes, idx: int) -> Tuple[Optional[int], bytes, int, int]:
    """Devuelve (tag, value, next_idx, header_start) o (None, b'', idx, idx)."""
    if idx >= len(data):
        return None, b"", idx, idx
    start = idx
    tag = data[idx]
    idx += 1
    if (tag & 0x1F) == 0x1F:  # tag largo (raro en TCAP/MAP)
        if idx >= len(data):
            return None, b"", start, start
        tag_bytes = [tag]
        while idx < len(data):
            b = data[idx]
            tag_bytes.append(b)
            idx += 1
            if (b & 0x80) == 0 or len(tag_bytes) > 4:
                break
        tag = int.from_bytes(tag_bytes[:2], "big") if len(tag_bytes) <= 2 else tag
    length, idx = _ber_read_length(data, idx)
    if length is None or idx + length > len(data):
        return None, b"", start, start
    return tag, data[idx:idx + length], idx + length, start


def _iter_ber_tlvs(data: bytes, start: int = 0, end: Optional[int] = None):
    if end is None:
        end = len(data)
    idx = start
    while idx < end:
        tag, value, nxt, _ = _ber_read_tlv(data, idx)
        if tag is None or nxt <= idx:
            break
        yield tag, value, idx, nxt
        idx = nxt


def _looks_like_rpdu(data: bytes) -> bool:
    """Heurística conservadora para RP-DATA/RP-ACK/RP-ERROR/SMS-SUBMIT-REPORT."""
    if len(data) < 5:
        return False
    mti = data[0] & 0x07
    if mti not in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06):
        return False
    # RP-SMMA: solo MTI + MR
    if mti == 0x06:
        return len(data) in (2, 3)
    # RP-ACK/ERROR: MTI + MR + optional RP-User-Data
    if mti in (0x02, 0x03, 0x04, 0x05):
        if len(data) < 2:
            return False
        if len(data) == 2:
            return True
        # RP-User-Data IE opcional: IEI + len + value
        # En la práctica RP-ACK n->ms puede llevar RP-User-Data.
        pos = 2
        if mti in (0x04, 0x05):
            # RP-ERROR: RP-Cause(1) + RP-User-Data-len(1)+...
            if pos >= len(data):
                return False
            pos += 1  # RP-Cause
            if pos == len(data):
                return True
        if pos >= len(data):
            return True
        udl = data[pos]
        return pos + 1 + udl <= len(data)
    # RP-DATA
    if len(data) < 6:
        return False
    pos = 2  # MTI + MR
    oa_len = data[pos]
    pos += 1
    if pos + oa_len > len(data):
        return False
    pos += oa_len
    if pos >= len(data):
        return False
    da_len = data[pos]
    pos += 1
    if pos + da_len > len(data):
        return False
    pos += da_len
    if pos >= len(data):
        return False
    udl = data[pos]
    pos += 1
    return pos + udl <= len(data)


def _looks_like_tpdu(tpdu: bytes) -> bool:
    """Validación estructural mínima de TPDU SMS para evitar falsos positivos."""
    if len(tpdu) < 2:
        return False
    first = tpdu[0]
    mti = first & 0x03
    if mti not in (0, 1, 2):
        return False
    idx = 1
    try:
        if mti == 1:  # SUBMIT
            idx += 1  # MR
            if idx >= len(tpdu):
                return False
            digits = tpdu[idx]; idx += 1
            if idx >= len(tpdu):
                return False
            toa = tpdu[idx]; idx += 1
            if (toa & 0x80) == 0 or digits > 20:
                return False
            idx += (digits + 1) // 2
        elif mti == 0:  # DELIVER
            if idx >= len(tpdu):
                return False
            digits = tpdu[idx]; idx += 1
            if idx >= len(tpdu):
                return False
            toa = tpdu[idx]; idx += 1
            if (toa & 0x80) == 0 or digits > 20:
                return False
            idx += (digits + 1) // 2
        else:  # STATUS-REPORT
            idx += 1  # MR
            if idx >= len(tpdu):
                return False
            digits = tpdu[idx]; idx += 1
            if idx >= len(tpdu):
                return False
            toa = tpdu[idx]; idx += 1
            if (toa & 0x80) == 0 or digits > 20:
                return False
            idx += (digits + 1) // 2
        if idx > len(tpdu):
            return False
        # PID+DCS deben caber para SUBMIT/DELIVER; STATUS-REPORT tiene campos fijos.
        if mti in (0, 1):
            if idx + 2 > len(tpdu):
                return False
        return True
    except Exception:
        return False


def _parse_rpdu(rpdu: bytes) -> Optional[Dict[str, Any]]:
    """Extrae la TPDU de un RPDU (RP-DATA). Devuelve None si no aplica."""
    if len(rpdu) < 2:
        return None
    raw_mti = rpdu[0]
    mti = raw_mti & 0x07
    # RP-DATA solamente: contiene TPDU en RP-User-Data (Autram enmascara 0x07).
    if mti not in (0x00, 0x01):
        return None
    if not _looks_like_rpdu(rpdu):
        return None
    pos = 2  # MTI + RP-Message-Reference
    oa_len = rpdu[pos]
    pos += 1 + oa_len
    if pos >= len(rpdu):
        return None
    da_len = rpdu[pos]
    pos += 1 + da_len
    if pos >= len(rpdu):
        return None
    udl = rpdu[pos]
    pos += 1
    if pos + udl > len(rpdu):
        return None
    tpdu = rpdu[pos:pos + udl]
    if not _looks_like_tpdu(tpdu):
        return None
    return {
        "mti": mti,
        "mr": rpdu[1],
        "tpdu": tpdu,
    }


def _extract_tpdus_from_rpdu_payload(payload: bytes) -> List[bytes]:
    tpdus: List[bytes] = []
    seen: set = set()
    parsed = _parse_rpdu(payload)
    if parsed and parsed["tpdu"]:
        key = parsed["tpdu"]
        if key not in seen:
            seen.add(key)
            tpdus.append(parsed["tpdu"])
    return tpdus


_DTAP_CP_DATA_RE = re.compile(
    rb"[\x09\x19\x29\x39\x49\x59\x69\x79\x89\x99\xa9\xb9\xc9\xd9\xe9\xf9]\x01")


def _extract_sms_from_dtap_payload(data: bytes) -> List[Tuple[str, bytes]]:
    """Busca CP-DATA/RP-DATA con TPDU dentro de un flujo DTAP/NAS."""
    found: List[Tuple[str, bytes]] = []
    seen: set = set()
    i = 0
    n = len(data)
    while i + 3 <= n:
        # DTAP SMS: PD=0x09 (nibble bajo), TI en nibble alto; CP-DATA = 0x01.
        match = _DTAP_CP_DATA_RE.search(data, i)
        if match is None:
            break
        i = match.start()
        if i + 3 > n:
            break
        # CP-User-Data IEI normalmente 0x01, longitud 1 byte.
        # Layout común: [PD/TI][01 CP-DATA][len][RPDU...]
        cp_len = data[i + 2]
        rp_start = i + 3
        rp_end = rp_start + cp_len
        if cp_len >= 2 and rp_end <= n:
            parsed = _parse_rpdu(data[rp_start:rp_end])
            if parsed and parsed["tpdu"] not in seen:
                seen.add(parsed["tpdu"])
                found.append(("DTAP/RP", parsed["tpdu"]))
                i = rp_end
                continue
        # Variante con IEI de CP-User-Data: [PD/TI][01][01 IEI][len][RPDU]
        if i + 4 <= n and data[i + 2] == 0x01:
            cp_len2 = data[i + 3]
            rp_start2 = i + 4
            rp_end2 = rp_start2 + cp_len2
            if cp_len2 >= 2 and rp_end2 <= n:
                parsed = _parse_rpdu(data[rp_start2:rp_end2])
                if parsed and parsed["tpdu"] not in seen:
                    seen.add(parsed["tpdu"])
                    found.append(("DTAP/RP", parsed["tpdu"]))
                    i = rp_end2
                    continue
        i += 1
    return found


def _parse_tcap_components(data: bytes) -> List[Tuple[str, bytes]]:
    """Extrae componentes TCAP invoke/returnResult/returnError con su payload."""
    out: List[Tuple[str, bytes]] = []
    for tag, value, _s, _e in _iter_ber_tlvs(data, 0, len(data)):
        name = None
        if tag == 0xA1:
            name = "invoke"
        elif tag == 0xA2:
            name = "returnResultLast"
        elif tag == 0xA7:
            name = "returnResult"
        elif tag == 0xA3:
            name = "returnError"
        if name:
            out.append((name, value))
    return out


def _parse_invoke_component(value: bytes) -> Optional[Dict[str, Any]]:
    """Parsea invokeID y opcode local de un componente invoke."""
    invoke_id = None
    opcode = None
    arg = b""
    items = list(_iter_ber_tlvs(value, 0, len(value)))
    for idx, (tag, val, _s, _e) in enumerate(items):
        if tag == 0x02 and invoke_id is None:
            invoke_id = int.from_bytes(val, "big", signed=True) if val else 0
            continue
        if opcode is None and tag in (0x02, 0x06):
            opcode = int.from_bytes(val, "big") if val else None
            continue
        # opcode envuelto en SEQUENCE universal (constructor 0x30) visto en algunos stacks
        if opcode is None and tag == 0x30:
            for inner_tag, inner_val, _a, _b in _iter_ber_tlvs(val, 0, len(val)):
                if inner_tag in (0x02, 0x06):
                    opcode = int.from_bytes(inner_val, "big") if inner_val else None
                    break
            continue
        # argumento: cualquier constructor restante
        if tag & 0x20:
            # si es el primer constructor y opcode ya apareció o no, tratar como argumento
            # pero evitar confundir el opcode SEQUENCE ya consumido
            pass
    # argumento: último TLV constructor (típicamente 0x30 SEQUENCE)
    for tag, val, _s, _e in reversed(items):
        if tag & 0x20:
            # descartar si parece el contenedor de opcode (contiene solo oid/int corto)
            if tag == 0x30 and len(items) >= 2:
                inner = list(_iter_ber_tlvs(val, 0, len(val)))
                if inner and all(t in (0x02, 0x06) for t, _v, _a, _b in inner):
                    continue
            arg = val
            break
    return {"invoke_id": invoke_id, "opcode": opcode, "argument": arg}


def _parse_return_result_component(value: bytes) -> Dict[str, Any]:
    invoke_id = None
    opcode = None
    result = b""
    items = list(_iter_ber_tlvs(value, 0, len(value)))
    for tag, val, _s, _e in items:
        if tag == 0x02 and invoke_id is None:
            invoke_id = int.from_bytes(val, "big", signed=True) if val else 0
        elif tag == 0x30 and opcode is None:
            inner = list(_iter_ber_tlvs(val, 0, len(val)))
            for inner_tag, inner_val, _a, _b in inner:
                if inner_tag in (0x02, 0x06) and opcode is None:
                    opcode = int.from_bytes(inner_val, "big") if inner_val else None
                elif inner_tag & 0x20:
                    result = inner_val
            # si la secuencia no era opcode+result sino solo resultado
            if opcode is None and inner:
                result = val
        elif tag & 0x20 and not result:
            result = val
    return {"invoke_id": invoke_id, "opcode": opcode, "result": result}


_TPDU_DIRECT_VALIDATOR: Optional["SMSAnomalyDetector"] = None


def _looks_like_direct_tpdu(tpdu: bytes) -> bool:
    """Valida un TPDU SMS directo en sm-RP-UI (sin envoltorio RP-DATA).

    Algunos stacks colocan el TPDU tal cual dentro del OCTET STRING
    sm-RP-UI. Se exige estructura completa y longitud exacta para no
    confundir otros OCTET STRING del argumento MAP con un SMS.
    """
    if not _looks_like_tpdu(tpdu):
        return False
    global _TPDU_DIRECT_VALIDATOR
    try:
        if _TPDU_DIRECT_VALIDATOR is None:
            _TPDU_DIRECT_VALIDATOR = SMSAnomalyDetector(smsc_mode="no")
        res, _state = _TPDU_DIRECT_VALIDATOR._analyze_tpdu(tpdu, 0, "N/A", "MAP")
    except Exception:
        return False
    return bool(res) and "error" not in res and bool(res.get("_exact_length"))


def _extract_tpdus_from_map_argument(arg: bytes) -> List[bytes]:
    """Extrae TPDU(s) de sm-RP-UI dentro de argumentos MAP SMS."""
    tpdus: List[bytes] = []
    seen: set = set()

    def add(tpdu: Optional[bytes]) -> None:
        if tpdu and tpdu not in seen and len(tpdu) >= 2:
            seen.add(tpdu)
            tpdus.append(tpdu)

    # Recorre TLVs buscando OCTET STRING que sea RPDU válido.
    def walk(data: bytes, depth: int = 0) -> None:
        if depth > 6:
            return
        for tag, val, _s, _e in _iter_ber_tlvs(data, 0, len(data)):
            if tag == 0x04:  # OCTET STRING
                parsed = _parse_rpdu(val)
                if parsed:
                    add(parsed["tpdu"])
                    continue
                # Algunos stacks meten el TPDU directo en sm-RP-UI (sin RP-DATA).
                if _looks_like_direct_tpdu(val):
                    add(val)
            if tag & 0x20 and val:
                walk(val, depth + 1)

    walk(arg, 0)

    # Fallback: escaneo lineal de OCTET STRING BER con RPDU válido.
    i = 0
    while i + 4 <= len(arg):
        if arg[i] == 0x04:
            length, lidx = _ber_read_length(arg, i + 1)
            if length is not None and lidx + length <= len(arg):
                candidate = arg[lidx:lidx + length]
                parsed = _parse_rpdu(candidate)
                if parsed:
                    add(parsed["tpdu"])
                elif _looks_like_direct_tpdu(candidate):
                    add(candidate)
                i = lidx + length
                continue
        i += 1
    return tpdus


def _extract_tpdus_from_tcap(tcap: bytes) -> List[Tuple[str, bytes]]:
    """Extrae TPDUs desde TCAP/MAP (Begin/Continue/End)."""
    found: List[Tuple[str, bytes]] = []
    seen: set = set()
    if not tcap or tcap[0] not in (0x62, 0x65, 0x64, 0x67):
        return found

    # Buscar componente portion (tag 0x6C) en cualquier nivel.
    component_payloads: List[bytes] = []

    def walk_components(data: bytes, depth: int = 0) -> None:
        if depth > 8:
            return
        for tag, val, _s, _e in _iter_ber_tlvs(data, 0, len(data)):
            if tag == 0x6C:
                component_payloads.append(val)
            elif tag & 0x20:
                walk_components(val, depth + 1)

    walk_components(tcap, 0)
    if not component_payloads:
        # a veces components vienen directo sin encontrar 0x6C por estructura rara
        component_payloads.append(tcap)

    for comp_payload in component_payloads:
        for comp_name, comp_val in _parse_tcap_components(comp_payload):
            tpdus: List[bytes] = []
            label = "TCAP/MAP"
            if comp_name == "invoke":
                inv = _parse_invoke_component(comp_val)
                if inv:
                    opcode = inv.get("opcode")
                    arg = inv.get("argument", b"")
                    if opcode in MAP_SMS_OPCODES:
                        label = f"MAP/{MAP_SMS_OPCODES[opcode]}"
                        tpdus = _extract_tpdus_from_map_argument(arg)
                    # No fallback genérico: solo operaciones SMS conocidas (evita ruido).
            elif comp_name in ("returnResultLast", "returnResult"):
                rr = _parse_return_result_component(comp_val)
                result = rr.get("result", b"")
                opcode = rr.get("opcode")
                if result and (opcode is None or opcode in MAP_SMS_OPCODES):
                    tpdus = _extract_tpdus_from_map_argument(result)
                    if tpdus:
                        label = f"MAP/{MAP_SMS_OPCODES.get(opcode, f'op-{opcode}' if opcode is not None else 'result')}"
            for tpdu in tpdus:
                if tpdu not in seen:
                    seen.add(tpdu)
                    found.append((label, tpdu))
    return found


def _extract_tpdus_from_sccp_udt(data: bytes) -> List[Tuple[str, bytes]]:
    if len(data) < 5:
        return []
    msg_type = data[0]
    # UDT
    if msg_type == 0x09:
        # class+handling(1) + ptr1 + ptr2 + ptr3
        if len(data) < 5:
            return []
        ptr_data = data[4]
        # data pointer is relative to its own position
        data_ptr_pos = 4
        data_pos = data_ptr_pos + ptr_data
        if data_pos >= len(data):
            return []
        ud_len = data[data_pos]
        ud_start = data_pos + 1
        ud_end = ud_start + ud_len
        if ud_end > len(data):
            return []
        user_data = data[ud_start:ud_end]
        return _extract_tcap_or_dtap(user_data)
    # XUDT / LUDT / XUDTS / LUDTS
    if msg_type in (0x11, 0x13, 0x12, 0x14):
        # XUDT: type, proto class, hop counter, p1, p2, p3, p4... (1-byte pointers)
        # LUDT: type, proto class, hop counter, p1(2), p2(2), p3(2), p4(2) (2-byte pointers)
        if msg_type in (0x11, 0x12):  # XUDT/XUDTS
            if len(data) < 7:
                return []
            # pointers (1 byte) at 3:called,4:calling,5:data,6:segmentation/optional
            ptr_pos = 5
            ptr_data = data[ptr_pos]
            if ptr_data == 0:
                return []
            data_pos = ptr_pos + ptr_data
            if data_pos >= len(data):
                return []
            ud_len = data[data_pos]
            ud_start = data_pos + 1
        else:  # LUDT/LUDTS (Q.713): pointer to long data is the 3rd pointer (offset 7), 2 bytes LE
            if len(data) < 11:
                return []
            ptr_pos = 7
            ptr_data = struct.unpack_from("<H", data, ptr_pos)[0]
            if ptr_data == 0:
                return []
            data_pos = ptr_pos + ptr_data
            if data_pos + 2 > len(data):
                # fallback defensivo: algunas trazas usan longitud de 1 byte
                if data_pos < len(data):
                    ud_len = data[data_pos]
                    ud_start = data_pos + 1
                    ud_end = ud_start + ud_len
                    if ud_end <= len(data):
                        return _extract_tcap_or_dtap(data[ud_start:ud_end])
                return []
            ud_len = struct.unpack_from("<H", data, data_pos)[0]
            ud_start = data_pos + 2
        ud_end = ud_start + ud_len
        if ud_len == 0 or ud_end > len(data):
            # Autram (Q.713 §4.10) lee el TCAP hasta el final del segmento:
            # algunas trazas no rellenan el octeto de longitud de XUDT.
            if ud_start < len(data):
                return _extract_tcap_or_dtap(data[ud_start:])
            return []
        return _extract_tcap_or_dtap(data[ud_start:ud_end])
    # DT1
    if msg_type == 0x06:
        # type + dest local ref(3) + segment/reasm + data ptr
        if len(data) < 6:
            return []
        ptr_data = data[5]
        ptr_pos = 5
        if ptr_data == 0:
            return []
        data_pos = ptr_pos + ptr_data
        if data_pos >= len(data):
            return []
        ud_len = data[data_pos]
        ud_start = data_pos + 1
        ud_end = ud_start + ud_len
        if ud_end > len(data) or ud_len == 0:
            return []
        return _extract_tcap_or_dtap(data[ud_start:ud_end])
    return []


def _extract_tcap_or_dtap(user_data: bytes) -> List[Tuple[str, bytes]]:
    if not user_data:
        return []
    # TCAP
    if user_data[0] in (0x62, 0x65, 0x64, 0x67):
        found = _extract_tpdus_from_tcap(user_data)
        if found:
            return found
    # DTAP SMS (BSSAP/RANAP llevan DTAP directo; BSSAP tiene un wrapper pero DTAP aparece dentro)
    found = _extract_sms_from_dtap_payload(user_data)
    if found:
        return found
    # BSSAP: discriminator 0x00/0x01 + payload; buscar DTAP embebido
    if len(user_data) > 3 and user_data[0] in (0x00, 0x01):
        # BSSAP header: msg type + length? (depende de variante)
        # Intentar escanear desde offset 1/2/3
        for off in (1, 2, 3, 4):
            if off < len(user_data):
                sub = _extract_sms_from_dtap_payload(user_data[off:])
                if sub:
                    return sub
    # Sin heurística RPDU genérica: evita falsos positivos sobre bytes arbitrarios.
    return []


def _extract_tpdus_from_m3ua(payload: bytes) -> List[Tuple[str, bytes]]:
    if len(payload) < 8:
        return []
    version, _reserved, msg_class, msg_type = payload[0], payload[1], payload[2], payload[3]
    if version != 0x01:
        return []
    if not (msg_class == 0x01 and msg_type == 0x01):  # Transfer / Payload Data
        return []
    msg_len = struct.unpack(">I", payload[4:8])[0]
    # Autram rechaza mensajes truncados (msg_len > len): longitudes inventadas
    # provocan falsos positivos al reinterpretar bytes posteriores.
    if msg_len < 8 or msg_len > len(payload):
        return []
    found: List[Tuple[str, bytes]] = []
    # Buscar parámetros Protocol Data (tag 0x0210)
    pos = 8
    while pos + 4 <= msg_len:
        tag, plen = struct.unpack(">HH", payload[pos:pos + 4])
        if plen < 4 or pos + plen > msg_len:
            break
        val = payload[pos + 4:pos + plen]
        if tag == 0x0210 and len(val) >= 16:
            # OPC(4) DPC(4) SI(1) NI(1) MP(1) SLS(1) + protocol data
            si = val[8]
            proto_data = val[12:]
            if si == 3 and proto_data:  # SCCP
                found.extend(_extract_tpdus_from_sccp_udt(proto_data))
        # padding
        pad = (4 - (plen % 4)) % 4
        pos += plen + pad
    return found


SGSAP_IEI_NAS_MESSAGE_DATA = 0x16


def _parse_sgsap_ies(payload: bytes, start: int, len_size: int
                     ) -> Optional[List[bytes]]:
    """Devuelve los valores del IE NAS-Message-Data o None si la TLV no cuadra.

    ``len_size`` es 1 para el formato TS 29.118/Autram
    (IEI + longitud de 1 octeto + valor) y 2 para el formato legado
    observado en algunas trazas (IEI + longitud de 2 octetos + valor).
    """
    nas_values: List[bytes] = []
    pos = start
    n = len(payload)
    while pos < n:
        if pos + 1 + len_size > n:
            return None
        iei = payload[pos]
        if len_size == 1:
            ie_len = payload[pos + 1]
        else:
            ie_len = (payload[pos + 1] << 8) | payload[pos + 2]
        val_start = pos + 1 + len_size
        val_end = val_start + ie_len
        if val_end > n:
            return None
        if iei == SGSAP_IEI_NAS_MESSAGE_DATA:
            nas_values.append(payload[val_start:val_end])
        pos = val_end
    return nas_values if pos == n else None


def _extract_tpdus_from_sgsap(payload: bytes) -> List[Tuple[str, bytes]]:
    """Extrae TPDUs SMS de SGsAP (NAS message container con DTAP SMS).

    Sigue el formato de TS 29.118 y Autram: Message Type (1 octeto) seguido
    de IEs IEI + longitud (1 octeto) + valor. Se conserva compatibilidad con
    el layout legado que incluía una longitud de mensaje de 3 octetos y
    longitudes de IE de 2 octetos.
    """
    found: List[Tuple[str, bytes]] = []
    seen: set = set()
    if len(payload) < 2:
        return found

    layouts: List[Tuple[int, int]] = []
    if len(payload) >= 4 and int.from_bytes(payload[1:4], "big") == len(payload) - 4:
        layouts.append((4, 2))
    layouts.append((1, 1))
    if len(payload) >= 4:
        layouts.append((4, 2))

    for ies_start, len_size in layouts:
        nas_values = _parse_sgsap_ies(payload, ies_start, len_size)
        if not nas_values:
            continue
        for ie_val in nas_values:
            for label, tpdu in _extract_sms_from_dtap_payload(ie_val):
                if tpdu not in seen:
                    seen.add(tpdu)
                    found.append(("SGsAP/" + label, tpdu))
        if found:
            return found

    # Fallback: escaneo directo del contenedor por si algún stack omite TLVs.
    for label, tpdu in _extract_sms_from_dtap_payload(payload):
        if tpdu not in seen:
            seen.add(tpdu)
            found.append(("SGsAP/" + label, tpdu))
    return found


def _extract_sms_from_sctp_payload(pkt_num: int, proto: int, l4_payload: bytes,
                                   reassembly: Optional[Dict[Any, Any]] = None
                                   ) -> List[Tuple[str, Any]]:
    results: List[Tuple[str, Any]] = []
    if proto != 132 or len(l4_payload) < 16:
        return results
    # SCTP common header: src(2) dst(2) vtag(4) checksum(4)
    src_port, dst_port, vtag = struct.unpack(">HHI", l4_payload[:8])
    pos = 12
    seen: set = set()
    while pos + 4 <= len(l4_payload):
        chunk_type = l4_payload[pos]
        chunk_flags = l4_payload[pos + 1]
        chunk_len = struct.unpack(">H", l4_payload[pos + 2:pos + 4])[0]
        if chunk_len < 4 or pos + chunk_len > len(l4_payload):
            break
        chunk_value = l4_payload[pos + 4:pos + chunk_len]
        if chunk_type == SCTP_CHUNK_DATA and len(chunk_value) >= 12:
            # TSN(4) stream_id(2) stream_seq(2) ppid(4) + user data
            tsn, stream_id, stream_seq, ppid = struct.unpack(
                ">IHHI", chunk_value[:12])
            user_data = chunk_value[12:]
            b_bit = (chunk_flags & 0x02) != 0
            e_bit = (chunk_flags & 0x01) != 0
            message: Optional[Tuple[int, bytes]] = None
            frag_key = (src_port, dst_port, vtag, stream_id, stream_seq)
            if b_bit and e_bit:
                if reassembly is not None:
                    reassembly.pop(frag_key, None)
                if user_data:
                    message = (ppid, user_data)
            elif reassembly is not None:
                # Reensamblado SCTP (RFC 4960 §3.3.1): B inicia, E cierra y
                # los fragmentos consecutivos comparten stream y comparten
                # stream sequence con TSNs consecutivos.
                if b_bit:
                    reassembly[frag_key] = {
                        "buf": bytearray(user_data),
                        "ppid": ppid,
                        "last_tsn": tsn,
                    }
                else:
                    entry = reassembly.get(frag_key)
                    if entry is not None:
                        if entry["last_tsn"] + 1 == tsn:
                            entry["buf"].extend(user_data)
                            entry["last_tsn"] = tsn
                            if not entry["ppid"] and ppid:
                                entry["ppid"] = ppid
                            if e_bit:
                                if entry["buf"]:
                                    message = (entry["ppid"], bytes(entry["buf"]))
                                del reassembly[frag_key]
                        else:
                            del reassembly[frag_key]
                if len(reassembly) > 512:
                    for old_key in list(reassembly)[:256]:
                        reassembly.pop(old_key, None)
            if message is not None:
                ppid, user_data = message
                extracted: List[Tuple[str, bytes]] = []
                if ppid == M3UA_PPID:
                    extracted = _extract_tpdus_from_m3ua(user_data)
                elif ppid == SGSAP_PPID:
                    extracted = _extract_tpdus_from_sgsap(user_data)
                for label, tpdu in extracted:
                    key = (label, tpdu)
                    if key in seen:
                        continue
                    seen.add(key)
                    results.append((f"Paquete #{pkt_num} [{label} SCTP/{src_port}->{dst_port}]", tpdu))
        # chunks padded to 4 bytes
        pad = (4 - (chunk_len % 4)) % 4
        pos += chunk_len + pad
    return results


def extract_sms_from_raw_packet(pkt_num: int, link_type: int,
                                raw_pkt: bytes,
                                reassembly: Optional[Dict[Any, Any]] = None
                                ) -> List[Tuple[str, Any]]:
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

    elif proto == 132:  # SCTP (SS7/SIGTRAN: M3UA/SCCP/TCAP/MAP, SGsAP)
        results.extend(_extract_sms_from_sctp_payload(
            pkt_num, proto, l4_payload, reassembly))

    return results


class StatefulSMSAnalyzer:
    """Correlación con estado (sin reglas activas actualmente)."""

    def __init__(self):
        pass

    def register_message(self, sender: str, recipient: str, dcs: int,
                         srr_flag: Optional[int], msg_type: str,
                         csms_info: Optional[Tuple[str, int, int]], pdu_id: str):
        return

    def evaluate_correlations(self) -> List[Dict[str, Any]]:
        return []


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
        # TOA debe tener el bit 7 a 1 (3GPP TS 23.040 / 24.011). Rechaza
        # falsos positivos por desalineación (p. ej. texto interpretado como dirección).
        if (toa & 0x80) == 0:
            raise ValueError(f"TOA inválido 0x{toa:02X} (bit 7 debe ser 1)")
        # Address-Length es número de semi-octetos; el campo de dirección es
        # de 2-12 octetos (máx. 20 semi-octetos para numérico/alfanumérico).
        if digits_count > 20:
            raise ValueError(f"Longitud de dirección inválida: {digits_count} semi-octetos (máx. 20)")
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
    # Reglas TP-PID: A1, A2, A3, A7, A8
    # ------------------------------------------------------------------
    def _check_pid(self, pid: int, mti: int,
                   packet_id: str) -> List[Dict[str, str]]:
        anomalies: List[Dict[str, str]] = []

        if pid == 0x40:
            if mti == 0:
                _add_anomaly(
                    anomalies,
                    "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                    f"Mensaje Tipo 0 SMS-DELIVER detectado en {packet_id}. "
                    "El dispositivo confirma la recepción sin mostrar ni "
                    "notificar el mensaje al usuario.")
            elif mti == 1:
                _add_anomaly(
                    anomalies,
                    "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                    f"TP-PID=0x40 en SMS-SUBMIT ({packet_id}). El "
                    "comportamiento Tipo 0 se define al recibir en el ME; "
                    "su uso en MO es inusual.")
            else:
                _add_anomaly(
                    anomalies,
                    "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                    f"TP-PID=0x40 en SMS-STATUS-REPORT ({packet_id}).")
        elif 0x41 <= pid <= 0x47:
            n = pid - 0x40
            _add_anomaly(
                anomalies,
                f"A2 · Replace Short Message Type {n} (TP-PID=0x{pid:02X})",
                f"Comando de reemplazo de mensaje en memoria detectado "
                f"(TP-PID=0x{pid:02X}) en {packet_id}.")
        elif pid == 0x48:
            _add_anomaly(
                anomalies,
                "A3 · Device Triggering Short Message (TP-PID=0x48)",
                f"Mensaje de disparo de dispositivo IoT/M2M detectado "
                f"(TP-PID=0x48) en {packet_id}.")
        elif pid == 0x7D:
            _add_anomaly(
                anomalies,
                "A7 · ME Data download (TP-PID=0x7D)",
                f"TP-PID=0x7D (ME Data download) detectado en {packet_id}.")
        elif pid == 0x7E:
            _add_anomaly(
                anomalies,
                "A8 · ME De-personalization Short Message (TP-PID=0x7E)",
                f"TP-PID=0x7E (ME De-personalization) detectado en "
                f"{packet_id}.")

        return anomalies

    # ------------------------------------------------------------------
    # Inspección semántica (UDH: V1 e iMelody/V4)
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

        if udhi == 1 and udh_info.get('valid'):
            for ie in udh_info['ies']:
                iei = ie['iei']
                ied = ie['ied']
                iedl = ie['iedl']

                # V1: concatenación (IEI 0x00: ref 8-bit; IEI 0x08: ref 16-bit)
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
                                         f"UDH de CSMS presente en SMS de 1 solo fragmento (total=1, seq=1). Campo referencia oculto: 0x{ref_hex}")

                # iMelody (V4): IEI 0x0C EMS Sound / iMelody Object
                if iei == 0x0C:
                    footer_idx = ied.find(b"END:IMELODY")
                    if footer_idx != -1:
                        end_pos = footer_idx + len(b"END:IMELODY")
                        trailing = ied[end_pos:]
                        if trailing:
                            _add_anomaly(anomalies,
                                         "V4 · Melodious Sound (Padding tras END:IMELODY)",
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
            # En V4 post-UDH el texto visible termina en END:IMELODY; los bytes
            # posteriores son el canal oculto y se muestran aparte en PAYLOAD.
            footer_idx = payload.find(b"END:IMELODY")
            if footer_idx != -1:
                end = footer_idx + len(b"END:IMELODY")
                if end < len(payload):
                    payload = payload[:end]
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
        extra_bytes = b""
        exact_length = True
        length_ok = True
        expected_length: Optional[int] = None
        actual_length: Optional[int] = None
        has_udl = False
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
            expected_length = expected
            actual_length = actual
            user_data = raw[idx:idx + expected]
            if actual > expected:
                extra_bytes = raw[idx + expected:]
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
                expected_length = expected
                actual_length = actual
                user_data = raw[idx:idx + expected]
                if actual > expected:
                    extra_bytes = raw[idx + expected:]
                if actual != expected:
                    length_ok = False
                exact_length = (actual == expected)
            else:
                expected_length = 0
                actual_length = len(raw) - idx
                if idx < len(raw):
                    extra_bytes = raw[idx:]
                    length_ok = False
                exact_length = (idx == len(raw))

        # Reglas TP-PID: A1, A2, A3, A7, A8
        anomalies.extend(self._check_pid(pid, mti, packet_id))

        # Anomalías de longitud: C2 y C4
        if mti in (0, 1):
            if extra_bytes:
                expected = self._expected_ud_bytes(dcs, udl)
                _add_anomaly(
                    anomalies,
                    "C2 · Inconsistencia UDL (bytes sobrantes tras TP-UD)",
                    f"UDL declara {udl} ({expected} bytes esperados), pero "
                    f"existen bytes sobrantes ({len(extra_bytes)}): "
                    f"0x{extra_bytes.hex()} ('{_escape_bytes(extra_bytes)}').")
        else:
            if has_udl:
                expected = self._expected_ud_bytes(dcs, udl)
                if len(user_data) < expected:
                    _add_anomaly(
                        anomalies,
                        "C4 · STATUS-REPORT con UDL inconsistente (contenido truncado)",
                        f"TP-UDL declara {udl} ({expected} bytes esperados), "
                        f"pero solo existen {len(user_data)} bytes.")
                elif extra_bytes:
                    _add_anomaly(
                        anomalies,
                        "C4 · STATUS-REPORT con UDL inconsistente (bytes sobrantes)",
                        f"TP-UDL declara {udl} ({expected} bytes esperados), "
                        f"pero existen {len(user_data) + len(extra_bytes)} "
                        f"bytes; {len(extra_bytes)} sobrantes: "
                        f"0x{extra_bytes.hex()} ('{_escape_bytes(extra_bytes)}').")
            elif extra_bytes:
                _add_anomaly(
                    anomalies,
                    "C4 · Datos sobrantes tras STATUS-REPORT sin TP-UDL",
                    f"Existen {len(extra_bytes)} bytes tras los campos "
                    f"obligatorios sin TP-PI que declare TP-UDL: "
                    f"0x{extra_bytes.hex()} ('{_escape_bytes(extra_bytes)}').")

        # Semántica UDH: V1 e iMelody (V4)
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
            "extra_bytes": extra_bytes,
            "extra_hex": extra_bytes.hex(),
            "extra_ascii": _escape_bytes(extra_bytes) if extra_bytes else "",
            "udh": udh_info,
            "csms_info": csms_info,
            "benign_text": benign_text,
            "anomalies": anomalies,
            "parse_validation": {
                "exact_length": bool(exact_length),
                "expected_bytes": expected_length,
                "actual_bytes": actual_length,
            },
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

    def analyze_file(self, path: str) -> List[Tuple[str, Dict[str, Any]]]:
        results: List[Tuple[str, Dict[str, Any]]] = []
        for name, item in iter_pcap_stream(str(path)):
            if isinstance(item, dict):
                res = self.analyze_smpp_message(item, name)
            else:
                res = self.analyze_pdu_bytes(item, name)
            results.append((name, res))
        return results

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

        anomalies = self._check_pid(pid, mti, packet_id)
        sem_anoms, csms_info, udh_info = self._inspect_semantics(
            pid, dcs, udhi, short_message, msg_type, mti, packet_id)
        anomalies.extend(sem_anoms)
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
            "extra_bytes": b"",
            "extra_hex": "",
            "extra_ascii": "",
            "udh": udh_info,
            "csms_info": csms_info,
            "benign_text": benign_text,
            "anomalies": anomalies,
            "parse_validation": {
                "exact_length": True,
                "expected_bytes": len(short_message),
                "actual_bytes": len(short_message),
            },
        }
        self.stateful_analyzer.register_message(
            sender, recipient, dcs, srr_flag, msg_type, csms_info, packet_id)
        self.anomalies_found.extend(anomalies)
        return result

    def finalize_correlation(self) -> List[Dict[str, Any]]:
        correlated = self.stateful_analyzer.evaluate_correlations()
        self.anomalies_found.extend(correlated)
        return correlated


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
        pkt = _parse_packet_label(packet_name)
        anomalies: List[Dict[str, str]] = res.get("anomalies", [])
        udh = res.get("udh") or {}
        ies = udh.get("ies", []) if udh.get("valid") else []
        payload_after_udh = udh.get("payload_after", b"") if udh.get("valid") else b""
        csms = res.get("csms_info")
        dcs_info = classify_dcs(int(str(res.get("dcs", "0x00")), 16)) if isinstance(res.get("dcs"), str) else {}

        info: Dict[str, Any] = {
            "frame_number": pkt["frame_number"],
            "protocol": pkt["protocol"],
            "transport": pkt["transport"],
            "tpdu": _tpdu_fields(res, include_address=True),
            "parse_validation": _parse_validation_for(res),
            "analysis": {
                "primary_vector": "Sin anomalía detectada",
                "location": "",
                "mechanism": "",
                "covert_payload_hex": "",
                "covert_payload_ascii": "",
                "decoded_text": res.get("benign_text", "") or "",
            },
            "anomalies": anomalies,
        }
        # Unidad de TP-UDL según TS 23.040/23.038 (7-bit: septetos; resto: octetos).
        info["tpdu"]["tp_udl_unit"] = "septets" if dcs_info.get("codec") == "7bit" else "octets"

        # Prioridad del vector mostrado: iMelody (V4) > V1 > C2/C4 > otras.
        def find_anomaly(prefix: str, contains: Optional[str] = None) -> Optional[Dict[str, str]]:
            for a in anomalies:
                if a.get("vector", "").startswith(prefix):
                    if (contains is None
                            or contains in a.get("vector", "")
                            or contains in a.get("details", "")):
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
        v1 = find_anomaly("V1")
        analysis = info["analysis"]

        if v4_any:
            hidden = b""
            iei_0c_trailing = None
            iei_0c_visible = None
            for ie in ies:
                if ie["iei"] == 0x0C and b"END:IMELODY" in ie["ied"]:
                    footer_idx = ie["ied"].find(b"END:IMELODY")
                    end = footer_idx + len(b"END:IMELODY")
                    iei_0c_visible = ie["ied"][:end]
                    iei_0c_trailing = ie["ied"][end:]
                    break
            if v4_iei is not None and iei_0c_trailing is not None:
                hidden = iei_0c_trailing
                analysis["location"] = "IEI 0x0C (UDH)"
                if iei_0c_visible:
                    analysis["decoded_text"] = iei_0c_visible.decode("latin-1", errors="replace")
            else:
                footer_idx = payload_after_udh.find(b"END:IMELODY")
                if footer_idx != -1:
                    hidden = payload_after_udh[footer_idx + len(b"END:IMELODY"):]
                elif iei_0c_trailing:
                    hidden = iei_0c_trailing
                analysis["location"] = "Carga útil post-UDH"
            analysis["primary_vector"] = v4_any["vector"]
            analysis["covert_payload_hex"] = hidden.hex().upper()
            analysis["covert_payload_ascii"] = _escape_bytes(hidden)
            analysis["mechanism"] = (
                f"{len(hidden)} bytes ocultos tras END:IMELODY en {analysis['location']}."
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
            analysis["primary_vector"] = v1["vector"]
            analysis["location"] = "UDH Reference Number"
            analysis["covert_payload_hex"] = ref_bytes.hex().upper()
            analysis["covert_payload_ascii"] = _escape_bytes(ref_bytes)
            analysis["mechanism"] = (
                f"Incrustados {len(ref_bytes)} bytes secretos en el campo Reference Number "
                "del UDH (total=1, seq=1)."
            )
        elif find_anomaly("A1") or find_anomaly("A2") or find_anomaly("A3") or find_anomaly("A7") or find_anomaly("A8"):
            a_anom = (find_anomaly("A1") or find_anomaly("A2") or find_anomaly("A3")
                      or find_anomaly("A7") or find_anomaly("A8"))
            analysis["primary_vector"] = a_anom["vector"]
            vec = a_anom.get("vector", "")
            if vec.startswith(("A1", "A2", "A3", "A7", "A8")):
                analysis["location"] = "TP-PID (cabecera TPDU)"
            # Si también hay C2/C4, conservar payload sobrante como evidencia secundaria.
            extra_bytes = res.get("extra_bytes") or b""
            c_anom = find_anomaly("C2") or find_anomaly("C4")
            if c_anom and extra_bytes:
                analysis["covert_payload_hex"] = extra_bytes.hex().upper()
                analysis["covert_payload_ascii"] = _escape_bytes(extra_bytes)
                analysis["mechanism"] = (
                    f"{len(extra_bytes)} bytes sobrantes fuera del TP-UD (además de {vec.split('·')[0].strip()})."
                )
        elif find_anomaly("C2") or find_anomaly("C4"):
            c_anom = find_anomaly("C2") or find_anomaly("C4")
            extra_bytes = res.get("extra_bytes") or b""
            analysis["primary_vector"] = c_anom["vector"]
            if c_anom["vector"].startswith("C2"):
                analysis["location"] = "Bytes sobrantes tras TP-UD"
            elif extra_bytes:
                analysis["location"] = "Bytes sobrantes tras STATUS-REPORT"
            else:
                analysis["location"] = "Campos obligatorios STATUS-REPORT"
            analysis["covert_payload_hex"] = extra_bytes.hex().upper()
            analysis["covert_payload_ascii"] = _escape_bytes(extra_bytes) if extra_bytes else ""
            if extra_bytes:
                analysis["mechanism"] = (
                    f"{len(extra_bytes)} bytes sobrantes fuera del TP-UD."
                )
        elif anomalies:
            analysis["primary_vector"] = anomalies[0].get("vector", "Sin anomalía detectada")

        return info


TOOL_NAME = "sms_anomaly_detector"
SCHEMA_VERSION = "2.0"


def _parse_packet_label(packet_name: Optional[str]) -> Dict[str, Any]:
    """Descompone la etiqueta interna de paquete en campos estructurados.

    Acepta el formato interno "Paquete #N [protocolo transporte]" y etiquetas
    simples ("PDU-CLI", "PDU", "SMPP", "Hex Stream #N"). Devuelve
    frame_number, protocol y transport; no son campos de norma SMS.
    """
    info: Dict[str, Any] = {
        "label": packet_name or "",
        "frame_number": None,
        "protocol": None,
        "transport": None,
    }
    text_label = packet_name or ""
    m = re.search(r"#(\d+)", text_label)
    if m:
        info["frame_number"] = int(m.group(1))
    m = re.search(r"\[(.*?)\]", text_label)
    if m:
        inner = m.group(1).strip()
        # Ej.: "SGsAP/DTAP/RP SCTP/29920->29920" o "GSMTAP UDP/4729"
        parts = inner.rsplit(" ", 1)
        if len(parts) == 2 and (
            "/" in parts[1] or parts[1].startswith(("SCTP", "UDP", "TCP"))
        ):
            info["protocol"] = parts[0]
            info["transport"] = parts[1]
        else:
            info["protocol"] = inner
    else:
        upper = text_label.strip().upper()
        if upper.startswith("HEX STREAM"):
            info["protocol"] = "Hex Stream"
            info["transport"] = "TXT"
        elif upper in ("PDU", "PDU-CLI"):
            info["protocol"] = "PDU"
            info["transport"] = "CLI" if upper == "PDU-CLI" else None
        elif upper == "SMPP":
            info["protocol"] = "SMPP"
    if text_label.startswith("Paquete #") and info["frame_number"] is not None:
        info["label"] = f"Paquete #{info['frame_number']}"
    return info


def _parse_validation_for(res: Dict[str, Any]) -> Dict[str, Any]:
    pv = res.get("parse_validation") or {}
    return {
        "exact_length": pv.get("exact_length"),
        "expected_bytes": pv.get("expected_bytes"),
        "actual_bytes": pv.get("actual_bytes"),
    }


def _parse_only(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [part.strip().upper() for part in str(value).split(",") if part.strip()]


def _vector_matches(vector: Optional[str], only: List[str]) -> bool:
    if not only:
        return True
    v = (vector or "").upper()
    return any(v.startswith(prefix) for prefix in only)


def _resolve_jobs(value: Any, num_paths: int) -> int:
    if isinstance(value, str) and value.strip().lower() == "auto":
        cpus = os.cpu_count() or 1
        return max(1, min(cpus, max(1, num_paths), 8))
    try:
        jobs = int(value)
    except Exception:
        jobs = 1
    return max(1, jobs)


def _default_json_output_path(mode: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Path("results") / f"sms_{mode}_{stamp}.json"


def _unique_output_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    counter = 2
    while True:
        candidate = path.with_name(f"{stem}_{counter}{suffix}")
        if not candidate.exists():
            return candidate
        counter += 1


def _emit_json_payload(payload: Dict[str, Any], args: argparse.Namespace, mode: str) -> None:
    """Guarda el resultado en JSON; no imprime resultados por stdout.

    Con --output RUTA se usa esa ruta; sin ruta (o sin --output) se genera
    results/sms_<modo>_YYYYMMDD_HHMMSS.json.
    """
    spec = getattr(args, "output", None)
    generated = True
    try:
        if spec is None or not str(spec).strip():
            path = _unique_output_path(_default_json_output_path(mode))
        else:
            raw = str(spec).strip()
            p = Path(raw).expanduser()
            if (p.exists() and p.is_dir()) or raw.endswith(("/", "\\")):
                p.mkdir(parents=True, exist_ok=True)
                path = _unique_output_path(p / _default_json_output_path(mode).name)
            else:
                path = p
                generated = False
        if generated and path.exists():
            path = _unique_output_path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[!] No se pudo guardar el JSON: {exc}", file=sys.stderr)
        return
    if getattr(sys.stderr, "isatty", lambda: False)():
        print(f"[i] JSON guardado en: {path}", file=sys.stderr)


def _run_metadata(args: argparse.Namespace) -> Dict[str, Any]:
    return {"smsc_mode": getattr(args, "smsc", None)}


def _tpdu_fields(res: Dict[str, Any], *, include_address: bool = True) -> Dict[str, Any]:
    """Campos TPDU con nombres alineados a 3GPP TS 23.040 / 23.038."""
    msg_type = res.get("type")
    sender = res.get("sender") or ""
    recipient = res.get("recipient") or ""
    dcs_raw = res.get("dcs")
    try:
        dcs_int = int(str(dcs_raw), 16) if isinstance(dcs_raw, str) else int(dcs_raw or 0)
    except Exception:
        dcs_int = 0
    dcs_info = classify_dcs(dcs_int)
    out: Dict[str, Any] = {
        "message_type": msg_type,  # TP-MTI (SMS-DELIVER/SUBMIT/STATUS-REPORT)
        "tp_pid": res.get("pid"),   # TP-PID (Protocol Identifier)
        "tp_dcs": res.get("dcs"),   # TP-DCS (Data Coding Scheme)
        "tp_udl": res.get("udl"),   # TP-UDL (User Data Length)
        "tp_udl_unit": "septets" if dcs_info.get("codec") == "7bit" else "octets",  # TS 23.040
        "tp_udhi": bool(res.get("udhi")),  # TP-UDHI (User Data Header Indicator)
    }
    mr = res.get("mr")
    if msg_type in ("SMS-SUBMIT", "SMS-STATUS-REPORT"):
        out["tp_mr"] = mr  # TP-MR (Message Reference)
    if msg_type == "SMS-DELIVER":
        out["tp_sri"] = bool(res.get("srr_sri"))  # TP-SRI (Status Report Indication)
    elif msg_type == "SMS-SUBMIT":
        out["tp_srr"] = bool(res.get("srr_sri"))  # TP-SRR (Status Report Request)
    elif msg_type == "SMS-STATUS-REPORT":
        mms = res.get("mms")
        out["tp_mms"] = None if mms is None else bool(mms)  # TP-MMS (More Messages to Send)
    if include_address:
        # Nombres normativos por rol (TS 23.040): OA=DELIVER, DA=SUBMIT, RA=STATUS-REPORT.
        out["tp_oa"] = sender if msg_type == "SMS-DELIVER" else ""
        out["tp_da"] = recipient if msg_type == "SMS-SUBMIT" else ""
        out["tp_ra"] = recipient if msg_type == "SMS-STATUS-REPORT" else ""
        sca = res.get("smsc")
        out["sca"] = "" if sca in (None, "", "N/A") else sca  # TP-SC-Address (Service Centre)
    return out


def _has_extraction_finding(info: Dict[str, Any]) -> bool:
    analysis = info.get("analysis") or {}
    return bool(info.get("anomalies")) or bool(analysis.get("covert_payload_hex"))


def _resolve_capture_paths(args: argparse.Namespace) -> Tuple[Optional[List[Path]], Optional[Path], Optional[Path], Optional[str]]:
    """Devuelve (paths, directory, single_file, error)."""
    if args.file:
        single_file = Path(args.file).expanduser()
        if not single_file.exists() or not single_file.is_file():
            return None, None, single_file, f"No existe el archivo: {single_file}"
        return [single_file], single_file.parent, single_file, None
    directory = common.resolve_capture_dir(args.directory)
    try:
        paths = common.list_capture_files(directory)
    except (FileNotFoundError, NotADirectoryError, OSError) as exc:
        return None, directory, None, str(exc)
    return paths, directory, None, None


def _format_progress_bytes(value: int) -> str:
    if value >= 1024 ** 3:
        return f"{value / (1024 ** 3):.2f} GB"
    if value >= 1024 ** 2:
        return f"{value / (1024 ** 2):.1f} MB"
    if value >= 1024:
        return f"{value / 1024:.0f} KB"
    return f"{value} B"


class _ProgressReporter:
    """Progreso discreto por stderr; nunca escribe en stdout."""

    def __init__(self, paths: List[Path], enabled: bool, *,
                 sequential: bool = True, stream=None):
        self.enabled = bool(enabled)
        self.stream = stream if stream is not None else sys.stderr
        self.palette = common.Palette(common.colors_enabled(self.stream))
        self.is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.sequential = sequential
        self.paths = list(paths)
        self.sizes: List[int] = []
        for path in self.paths:
            try:
                self.sizes.append(path.stat().st_size)
            except OSError:
                self.sizes.append(0)
        self.currents = [0] * len(self.paths)
        self.total_bytes = sum(self.sizes)
        self.total_files = len(self.paths)
        self.completed = 0
        self.active_index = 0
        self._lock = threading.Lock()
        self._last_line = ""
        self._last_step = -1

    def _state(self) -> Tuple[str, int]:
        read = sum(self.currents)
        total = self.total_bytes
        pct = int(read * 100 / total) if total > 0 else 0
        if total > 0 and read >= total:
            pct = 100
        parts = [f"Progreso {pct:3d}%"]
        if total > 0:
            parts.append(
                f"({_format_progress_bytes(read)}/{_format_progress_bytes(total)})"
            )
        parts.append(f"archivos {self.completed}/{self.total_files}")
        if self.sequential and self.paths and 0 <= self.active_index < len(self.paths):
            parts.append(self.paths[self.active_index].name)
        return "  " + " · ".join(parts), pct

    def _emit(self, force: bool = False) -> None:
        if not self.enabled:
            return
        line, pct = self._state()
        if self.is_tty:
            if line == self._last_line and not force:
                return
            self.stream.write("\r\x1b[2K" + self.palette.dim(line))
            self.stream.flush()
            self._last_line = line
            return
        step = pct // 10
        if not force and step <= self._last_step:
            return
        if force and line == self._last_line:
            return
        self.stream.write(line + "\n")
        self.stream.flush()
        self._last_line = line
        self._last_step = step

    def _clear_line_locked(self) -> None:
        if self._last_line:
            self.stream.write("\r\x1b[2K")
            self.stream.flush()
            self._last_line = ""

    def update(self, index: int, current: int) -> None:
        if not self.enabled or not (0 <= index < len(self.paths)):
            return
        with self._lock:
            size = self.sizes[index]
            value = current if size <= 0 else min(max(0, current), size)
            if value > self.currents[index]:
                self.currents[index] = value
            self._emit()

    def set_active(self, index: int) -> None:
        if not (0 <= index < len(self.paths)):
            return
        with self._lock:
            self.active_index = index
            self._emit()

    def file_done(self, index: int) -> None:
        if not self.enabled:
            return
        with self._lock:
            if 0 <= index < len(self.paths):
                size = self.sizes[index]
                if size > 0:
                    self.currents[index] = size
                if self.sequential:
                    self.active_index = min(index + 1, len(self.paths) - 1)
            self.completed += 1
            self._emit(force=True)

    @contextmanager
    def paused(self):
        """Pausa la línea de progreso mientras el proceso principal imprime."""
        if not self.enabled:
            yield
            return
        with self._lock:
            if self.is_tty:
                self._clear_line_locked()
            yield

    def finish(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            if self.is_tty:
                self._clear_line_locked()
            else:
                self._emit(force=True)


_WORKER_PROGRESS_QUEUE: Any = None


def _init_worker_progress(progress_queue: Any) -> None:
    global _WORKER_PROGRESS_QUEUE
    _WORKER_PROGRESS_QUEUE = progress_queue


def _worker_progress_callback(index: int) -> Callable[[int, int], None]:
    q = _WORKER_PROGRESS_QUEUE
    if q is None:
        return lambda _current, _total: None

    def callback(current: int, _total: int) -> None:
        try:
            q.put_nowait((index, current))
        except Exception:
            pass

    return callback


def _drain_progress_queue(q: Any, reporter: _ProgressReporter) -> None:
    while True:
        try:
            item = q.get(timeout=0.2)
        except Empty:
            continue
        except (EOFError, OSError):
            break
        if item is None:
            while True:
                try:
                    pending = q.get_nowait()
                except Empty:
                    break
                except (EOFError, OSError):
                    break
                if pending is not None:
                    index, current = pending
                    reporter.update(index, current)
            break
        index, current = item
        reporter.update(index, current)


def _run_parallel_jobs(worker: Callable[[Any], Dict[str, Any]],
                       tasks: List[Any], paths: List[Path], workers: int,
                       progress: Optional[_ProgressReporter]):
    """Ejecuta tareas en paralelo en orden y devuelve (path, result)."""
    mp_ctx = multiprocessing.get_context("spawn")
    if progress is not None and progress.enabled:
        progress_queue = mp_ctx.Queue()
        drain = threading.Thread(
            target=_drain_progress_queue,
            args=(progress_queue, progress),
            daemon=True,
        )
        drain.start()
        try:
            with ProcessPoolExecutor(
                max_workers=workers,
                mp_context=mp_ctx,
                initializer=_init_worker_progress,
                initargs=(progress_queue,),
            ) as executor:
                for index, result in enumerate(executor.map(worker, tasks)):
                    progress.file_done(index)
                    yield paths[index], result
        finally:
            try:
                progress_queue.put_nowait(None)
            except Exception:
                pass
            drain.join(timeout=3.0)
            try:
                progress_queue.close()
            except Exception:
                pass
        return

    with ProcessPoolExecutor(max_workers=workers, mp_context=mp_ctx) as executor:
        for index, result in enumerate(executor.map(worker, tasks)):
            yield paths[index], result


def _analyze_extraer_capture(
    path_str: str, smsc_mode: str, check_format: bool,
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, Any]:
    path = Path(path_str)
    if check_format:
        fmt_error = common.capture_format_error(path)
        if fmt_error:
            return {"status": "error", "file": str(path), "error": fmt_error}
    extractor = CovertPayloadExtractor(smsc_mode=smsc_mode)
    items: List[Dict[str, Any]] = []
    parse_errors: List[Dict[str, str]] = []
    analyzed_count = 0
    stats = {"packets_read": 0, "sms_candidates": 0}
    try:
        for p_name, item in iter_pcap_stream(str(path), progress_callback, stats):
            meta = _parse_packet_label(p_name)
            display = meta["label"]
            if isinstance(item, dict):
                res = extractor.detector.analyze_smpp_message(item, display)
            else:
                res = extractor.detector.analyze_pdu_bytes(item, display)
            info = extractor.build_info(res, p_name)
            if "error" in info:
                parse_errors.append(
                    {"frame_number": meta["frame_number"], "error": info["error"]})
                continue
            analyzed_count += 1
            if _has_extraction_finding(info):
                items.append(info)
        corr = extractor.detector.finalize_correlation()
    except Exception as exc:
        return {"status": "error", "file": str(path), "error": str(exc)}
    file_record = {
        "path": str(path),
        "pdus_analyzed": analyzed_count,
        "items": items,
        "correlation": corr,
        "errors": parse_errors,
        "stats": stats,
    }
    return {"status": "ok", "record": file_record}


def _extraer_worker(task: Tuple[int, str, str, bool]) -> Dict[str, Any]:
    index, path_str, smsc_mode, check_format = task
    progress_cb = None
    if _WORKER_PROGRESS_QUEUE is not None:
        progress_cb = _worker_progress_callback(index)
    return _analyze_extraer_capture(
        path_str, smsc_mode, check_format, progress_cb)


def _iter_extraer_results(
    paths: List[Path], smsc_mode: str, is_folder_scan: bool, jobs: int,
    progress: Optional[_ProgressReporter] = None,
) -> Iterator[Tuple[Path, Dict[str, Any]]]:
    if is_folder_scan and len(paths) > 1 and jobs > 1:
        workers = min(jobs, len(paths), os.cpu_count() or 1)
        tasks = [(i, str(p), smsc_mode, True) for i, p in enumerate(paths)]
        yield from _run_parallel_jobs(
            _extraer_worker, tasks, paths, workers, progress)
        return
    for index, path in enumerate(paths):
        if progress is not None:
            progress.set_active(index)
        callback = None
        if progress is not None and progress.enabled:
            callback = lambda current, _total, idx=index: progress.update(idx, current)
        yield path, _analyze_extraer_capture(
            str(path), smsc_mode, is_folder_scan, callback)
        if progress is not None:
            progress.file_done(index)


def _cli_extraer(args: argparse.Namespace) -> int:
    def _pdu_payload(items, correlation, errors, only):
        payload = {
            "tool": TOOL_NAME,
            "schema_version": SCHEMA_VERSION,
            "pdu": args.pdu,
            "items": items,
            "correlation": correlation,
            "summary": {"files": 0, "files_with_findings": 0,
                        "pdus_analyzed": 0 if errors else 1,
                        "items": len(items),
                        "correlated_anomalies": len(correlation)},
            "metadata": _run_metadata(args),
            "errors": errors,
        }
        if only:
            payload["filter"] = only
        return payload

    if args.pdu:
        extractor = CovertPayloadExtractor(smsc_mode=args.smsc)
        only = _parse_only(getattr(args, "only", None))
        res = extractor.detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        info = extractor.build_info(res, "PDU-CLI")
        if "error" in info:
            _emit_json_payload(
                _pdu_payload([], [], [info["error"]], only), args, "extraer")
            return 1
        corr = extractor.detector.finalize_correlation()
        items = [info] if _has_extraction_finding(info) else []
        if only:
            items = [
                i for i in items
                if _vector_matches((i.get("analysis") or {}).get("primary_vector"), only)
                or any(_vector_matches(a.get("vector"), only) for a in i.get("anomalies", []))
            ]
            corr = [c for c in corr if _vector_matches(c.get("vector"), only)]
        _emit_json_payload(_pdu_payload(items, corr, [], only), args, "extraer")
        return 0

    paths, directory, single_file, error = _resolve_capture_paths(args)
    if error or paths is None:
        print(f"[!] {error or 'No se pudieron cargar capturas'}", file=sys.stderr)
        return 1

    is_folder_scan = single_file is None
    jobs = _resolve_jobs(getattr(args, "jobs", "auto"), len(paths))
    only = _parse_only(getattr(args, "only", None))
    sequential_progress = not (is_folder_scan and len(paths) > 1 and jobs > 1)
    progress = _ProgressReporter(
        paths, _progress_enabled(args), sequential=sequential_progress)

    file_records: List[Dict[str, Any]] = []
    global_errors: List[Dict[str, str]] = []
    files_analyzed = 0
    total_pdus_analyzed = 0
    files_with_findings = 0
    total_items = 0
    total_corr = 0
    total_packets_read = 0
    total_sms_candidates = 0

    try:
        for path, result in _iter_extraer_results(
                paths, args.smsc, is_folder_scan, jobs, progress):
            if result.get("status") == "error":
                global_errors.append({"file": result["file"], "error": result["error"]})
                continue
            file_record = result["record"]
            items = file_record["items"]
            corr = file_record["correlation"]
            if only:
                items = [
                    i for i in items
                    if _vector_matches((i.get("analysis") or {}).get("primary_vector"), only)
                    or any(_vector_matches(a.get("vector"), only) for a in i.get("anomalies", []))
                ]
                corr = [c for c in corr if _vector_matches(c.get("vector"), only)]
                file_record["items"] = items
                file_record["correlation"] = corr
            parse_errors = file_record["errors"]
            analyzed_count = file_record["pdus_analyzed"]
            stats = file_record.get("stats") or {}
            total_packets_read += int(stats.get("packets_read", 0))
            total_sms_candidates += int(stats.get("sms_candidates", 0))
            files_analyzed += 1
            total_pdus_analyzed += analyzed_count
            total_items += len(items)
            total_corr += len(corr)
            if items or corr:
                files_with_findings += 1
            if items or corr or parse_errors:
                file_records.append(file_record)
    finally:
        progress.finish()

    summary_payload = {
        "files": files_analyzed,
        "files_with_findings": files_with_findings,
        "pdus_analyzed": total_pdus_analyzed,
        "items": total_items,
        "correlated_anomalies": total_corr,
        "packets_read": total_packets_read,
        "sms_candidates": total_sms_candidates,
    }

    payload = {
        "tool": TOOL_NAME,
        "schema_version": SCHEMA_VERSION,
        "directory": str(directory) if is_folder_scan else None,
        "files": file_records,
        "summary": summary_payload,
        "metadata": _run_metadata(args),
        "errors": global_errors,
    }
    if single_file is not None:
        payload["file"] = str(single_file)
    if only:
        payload["filter"] = only
    _emit_json_payload(payload, args, "extraer")
    return 1 if global_errors else 0


def _parse_jobs(value: str):
    if str(value).strip().lower() == "auto":
        return "auto"
    try:
        jobs = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("debe ser un entero positivo o 'auto'") from exc
    if jobs < 1:
        raise argparse.ArgumentTypeError("debe ser mayor o igual que 1")
    return jobs


def _progress_enabled(args: argparse.Namespace) -> bool:
    value = getattr(args, "progress", None)
    if value is None:
        return bool(getattr(sys.stderr, "isatty", lambda: False)())
    return bool(value)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sms_anomaly_detector.py",
        description="Sistema único de extracción forense de anomalías SMS/GSM (V1, V4/iMelody, A1, A2, A3, A7, A8, C2 y C4).",
        epilog=(
            "Ejemplos:\n"
            "  python scripts/sms_anomaly_detector.py extraer\n"
            "  python scripts/sms_anomaly_detector.py extraer --dir capturas\n"
            "  python scripts/sms_anomaly_detector.py extraer --dir capturas --jobs auto\n"
            "  python scripts/sms_anomaly_detector.py extraer --pdu \"0041...\" --smsc auto\n\n"
            "Notas:\n"
            "  - Si no se indica --dir ni --file, se analiza la carpeta capturas/.\n"
            "  - --file y --pdu están pensados para un único origen; --file es obsoleto.\n"
            "  - El resultado se guarda siempre en JSON en\n"
            "    results/sms_extraer_YYYYMMDD_HHMMSS.json y no se imprime en consola.\n"
            "    --output RUTA o --output CARPETA cambia el destino.\n"
            "  - En carpetas con varios archivos se analizan en paralelo (--jobs auto\n"
            "    por defecto; --jobs 1 fuerza el modo secuencial).\n"
            "  - --only A1,C2,V4 filtra los hallazgos por prefijo de vector.\n"
            "  - El progreso (archivo/porcentaje) se muestra en stderr solo si la\n"
            "    terminal es interactiva; --progress lo fuerza y --no-progress lo\n"
            "    oculta.\n"
            "  - Códigos de salida: 0 proceso correcto (con o sin hallazgos), 1 error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ext = sub.add_parser(
        "extraer",
        help="extraer payloads ocultos de una carpeta de capturas, un archivo o una PDU",
        description="Extrae payloads ocultos V1/V4 y bytes sobrantes C2/C4 de capturas, un archivo o una PDU.",
        epilog=(
            "Ejemplos:\n"
            "  python scripts/sms_anomaly_detector.py extraer\n"
            "  python scripts/sms_anomaly_detector.py extraer --dir capturas\n"
            "  python scripts/sms_anomaly_detector.py extraer --dir capturas --jobs auto\n"
            "  python scripts/sms_anomaly_detector.py extraer --dir capturas --only V4\n"
            "  python scripts/sms_anomaly_detector.py extraer --pdu \"0041...\" --smsc auto\n\n"
            "Notas:\n"
            "  - --only acepta prefijos/IDs separados por comas (ej. A1,C2,V4) y filtra\n"
            "    los items/hallazgos; los totales analizados se conservan.\n"
            "  - El resultado se guarda siempre en JSON en\n"
            "    results/sms_extraer_YYYYMMDD_HHMMSS.json sin imprimirlo en consola;\n"
            "    --output RUTA o --output CARPETA cambia el destino.\n"
            "  - El JSON incluye frame_number, protocol, transport, tpdu,\n"
            "    parse_validation (exact_length, expected_bytes, actual_bytes),\n"
            "    analysis y anomalies.\n"
            "  - El progreso (archivo/porcentaje) se muestra en stderr solo si la\n"
            "    terminal es interactiva; --progress lo fuerza y --no-progress lo oculta.\n\n"
            "Códigos de salida: 0 proceso correcto (con o sin hallazgos), 1 error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src_ext = p_ext.add_mutually_exclusive_group()
    src_ext.add_argument("--dir", "-d", "--carpeta", dest="directory",
                         help="Carpeta con archivos .pcap/.pcapng (por defecto capturas/)")
    src_ext.add_argument("--file", "-f", dest="file",
                         help="[Obsoleto] Un único archivo PCAP/PCAPNG o .txt con PDUs Hex")
    p_ext.add_argument("--pdu", "-p", help="PDU hexadecimal individual (opcional)")
    p_ext.add_argument("--smsc", choices=["auto", "yes", "no"], default="auto",
                       help="Modo de prefijo SMSC para --pdu: auto (por defecto), yes o no")
    p_ext.add_argument("--jobs", "-j", type=_parse_jobs, default="auto", metavar="N|auto",
                       help="Archivos a analizar en paralelo: N o auto (por defecto auto; 1 = secuencial)")
    p_ext.add_argument("--only", default=None, metavar="IDS",
                       help="Filtrar hallazgos por prefijo de vector (ej. A1,C2,V4)")
    p_ext.add_argument("--output", "-o", nargs="?", const="", default=None, metavar="RUTA",
                       help="Ruta/carpeta del JSON guardado (por defecto results/sms_extraer_<timestamp>.json)")
    prog_ext = p_ext.add_mutually_exclusive_group()
    prog_ext.add_argument("--progress", dest="progress", action="store_true",
                          help="Mostrar el progreso en stderr aunque no sea una terminal interactiva")
    prog_ext.add_argument("--no-progress", dest="progress", action="store_false",
                          help="Ocultar la línea de progreso")
    p_ext.set_defaults(progress=None)
    p_ext.set_defaults(handler=_cli_extraer)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    # Necesario en ejecutables PyInstaller que usan ProcessPoolExecutor en Windows.
    multiprocessing.freeze_support()
    raise SystemExit(main())
