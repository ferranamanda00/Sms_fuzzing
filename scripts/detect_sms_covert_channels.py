#!/usr/bin/env python3
"""
Detector Avanzado de Canales Ocultos y Anomalías en Tráfico SMS / GSM PDU
Soporta:
- Capturas PCAP y PCAPNG (GSMTAP/UDP, TCP/SMPP, Ethernet/SLL).
- Inspección profunda de tramas Hexadecimales PDU (SMS-SUBMIT, SMS-DELIVER, SMS-STATUS-REPORT).
- Análisis correlacionado e inter-mensaje (V5 alternancia DCS, V6 SRR sistemático, V2 duplicación ref).
- Verificación estricta de límites 3GPP TS 23.040 (UDL, UDHL, IEDL, TP-PID).
- Compatibilidad multiplataforma (ASCII-safe para consola Windows cp1252).
"""

import sys
import struct
import re
import argparse
from typing import List, Dict, Any, Tuple, Optional, Set
from collections import defaultdict

# Intentar reconfigurar stdout a UTF-8 de forma segura
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

# Puertos estándar
GSMTAP_PORT = 4729
SMPP_PORTS = {2775, 3550}

class StatefulSMSAnalyzer:
    """
    Analizador con estado para detectar anomalías que requieren correlación entre múltiples mensajes:
    - V5: Alternancia de DCS (7-bit / 8-bit) entre el mismo origen y destino.
    - V6: Solicitudes sistemáticas o atípicas de informes de estado (TP-SRR/SRI).
    - V2: Reutilización o patrón en números de referencia de CSMS.
    """
    def __init__(self):
        # (sender, recipient) -> list of (dcs, pdu_id)
        self.dcs_history = defaultdict(list)
        # sender -> { 'total': int, 'srr_count': int, 'history': list }
        self.srr_history = defaultdict(lambda: {'total': 0, 'srr_count': 0, 'history': []})
        # (sender, ref_num) -> list of (seq, total, pdu_id)
        self.csms_history = defaultdict(list)

    def register_message(self, sender: str, recipient: str, dcs: int, srr: int, 
                         csms_info: Optional[Tuple[str, int, int]], pdu_id: str):
        if sender and recipient:
            pair_key = (sender, recipient)
            self.dcs_history[pair_key].append((dcs, pdu_id))

        if sender:
            self.srr_history[sender]['total'] += 1
            self.srr_history[sender]['srr_count'] += (1 if srr == 1 else 0)
            self.srr_history[sender]['history'].append((srr, pdu_id))

        if csms_info and sender:
            ref_hex, total, seq = csms_info
            csms_key = (sender, ref_hex)
            self.csms_history[csms_key].append((seq, total, pdu_id))

    def evaluate_correlations(self) -> List[Dict[str, Any]]:
        anomalies = []

        # 1. Evaluar V5: Alternancia de DCS entre mismo emisor y receptor
        for (sender, recipient), history in self.dcs_history.items():
            if len(history) >= 2:
                dcs_types = set(d[0] for d in history)
                has_7bit = any(d in (0x00, 0x08) for d in dcs_types)
                has_8bit = any(d == 0x04 for d in dcs_types)
                if has_7bit and has_8bit:
                    pdu_ids = ", ".join(d[1] for d in history[:5])
                    anomalies.append({
                        "pdu_id": f"Flujo {sender}->{recipient}",
                        "vector": "V5 · Alternancia Encubierta de Codificación (TP-DCS)",
                        "risk": "ALTO (Canal Encubierto Detectado por Correlación)",
                        "details": f"Se detectó alternancia sistemática de TP-DCS (7-bit vs 8-bit) entre {sender} y {recipient} en mensajes: {pdu_ids}"
                    })

        # 2. Evaluar V6: Exceso o patrón repetitivo de TP-SRR
        for sender, stats in self.srr_history.items():
            total = stats['total']
            srr_count = stats['srr_count']
            if total >= 3:
                ratio = srr_count / total
                if 0.3 < ratio < 0.7 or ratio == 1.0:
                    history_str = "".join(str(h[0]) for h in stats['history'])
                    anomalies.append({
                        "pdu_id": f"Emisor {sender}",
                        "vector": "V6 · Solicitudes Sistemáticas de Informe de Estado (TP-SRR)",
                        "risk": "MEDIO/ALTO (Canal Encubierto en Banderas de Control)",
                        "details": f"Patrón atípico de TP-SRR desde emisor {sender} ({srr_count}/{total} mensajes con SRR=1). Patrón: {history_str}"
                    })

        # 3. Evaluar V2: Referencias estáticas o atípicas en CSMS
        for (sender, ref_hex), parts in self.csms_history.items():
            if len(parts) >= 2:
                try:
                    ref_bytes = bytes.fromhex(ref_hex)
                    if all(32 <= b <= 126 for b in ref_bytes):
                        ascii_str = ref_bytes.decode('ascii', errors='ignore')
                        pdu_ids = ", ".join(p[2] for p in parts)
                        anomalies.append({
                            "pdu_id": f"Emisor {sender}",
                            "vector": "V2 · CSMS Reference Number (Texto ASCII Oculto)",
                            "risk": "ALTO (Canal Encubierto Confirmado en UDH CSMS)",
                            "details": f"El campo referencia de CSMS '0x{ref_hex}' contiene texto ASCII imprimible ('{ascii_str}') en PDUs: {pdu_ids}"
                        })
                except Exception:
                    pass

        return anomalies


class SMSAnomalyDetector:
    def __init__(self):
        self.anomalies_found = []
        self.stateful_analyzer = StatefulSMSAnalyzer()

    def parse_bcd_address(self, raw: bytes, start_idx: int) -> Tuple[str, int, int]:
        """
        Parsea una dirección BCD (OA o DA). Retorna (address_str, next_idx, addr_len_digits).
        """
        if start_idx >= len(raw):
            raise ValueError("Fin de datos al leer longitud de dirección")
        
        addr_len_digits = raw[start_idx]
        if addr_len_digits == 0:
            return ("", start_idx + 1, 0)
        
        addr_bytes_count = (addr_len_digits + 1) // 2
        if start_idx + 1 + 1 + addr_bytes_count > len(raw):
            raise ValueError("PDU truncada al leer bytes de dirección")

        ton_npi = raw[start_idx + 1]
        addr_bcd_bytes = raw[start_idx + 2 : start_idx + 2 + addr_bytes_count]
        
        digits = []
        for b in addr_bcd_bytes:
            low = b & 0x0F
            high = (b >> 4) & 0x0F
            if low <= 9:
                digits.append(str(low))
            if high <= 9:
                digits.append(str(high))
        
        address_str = "".join(digits[:addr_len_digits])
        if (ton_npi & 0x70) == 0x10: # International number
            address_str = "+" + address_str

        next_idx = start_idx + 2 + addr_bytes_count
        return (address_str, next_idx, addr_len_digits)

    def analyze_pdu_bytes(self, raw: bytes, packet_id: str = "PDU") -> Dict[str, Any]:
        """
        Analiza una trama PDU binaria completa, validando límites y campos según 3GPP TS 23.040.
        """
        if len(raw) < 3:
            return {"error": "PDU demasiado corta (menos de 3 bytes)"}

        idx = 0
        smsc_info = ""

        # Detección de prefijo SMSC
        if raw[0] == 0:
            idx = 1
            smsc_info = "Ninguno (0x00)"
        elif 1 <= raw[0] <= 12 and 1 + raw[0] < len(raw):
            smsc_len = raw[0]
            candidate_tpdu_first = raw[1 + smsc_len]
            if (candidate_tpdu_first & 0x03) in (0, 1, 2):
                idx = 1 + smsc_len
                smsc_info = raw[1 : 1 + smsc_len].hex()
            else:
                idx = 0
        else:
            idx = 0

        if idx >= len(raw):
            return {"error": "PDU truncada tras cabecera SMSC"}

        first_octet = raw[idx]
        idx += 1

        mti = first_octet & 0x03          # Message Type Indicator (00=DELIVER, 01=SUBMIT, 10=STATUS-REPORT)
        udhi = (first_octet >> 6) & 0x01 # User Data Header Indicator
        srr_sri = (first_octet >> 5) & 0x01 # SRR en SUBMIT, SRI en DELIVER
        vpf = (first_octet >> 3) & 0x03     # Validity Period Format (SUBMIT)

        msg_types = {0: "SMS-DELIVER", 1: "SMS-SUBMIT", 2: "SMS-STATUS-REPORT", 3: "RESERVADO"}
        msg_type = msg_types.get(mti, "UNKNOWN")

        mr = None
        sender = ""
        recipient = ""

        try:
            if mti == 1: # SMS-SUBMIT
                if idx >= len(raw):
                    return {"error": "PDU truncada en MR (SUBMIT)"}
                mr = raw[idx]
                idx += 1
                recipient, idx, _ = self.parse_bcd_address(raw, idx)
            elif mti == 0: # SMS-DELIVER
                sender, idx, _ = self.parse_bcd_address(raw, idx)
            elif mti == 2: # SMS-STATUS-REPORT
                if idx >= len(raw):
                    return {"error": "PDU truncada en MR (STATUS-REPORT)"}
                mr = raw[idx]
                idx += 1
                recipient, idx, _ = self.parse_bcd_address(raw, idx)
            else:
                return {"error": f"Tipo de mensaje MTI={mti} no soportado"}
        except ValueError as e:
            return {"error": f"Error al parsear dirección PDU: {e}"}

        if idx + 2 > len(raw):
            return {"error": "PDU truncada antes de PID/DCS"}

        pid = raw[idx]
        dcs = raw[idx + 1]
        idx += 2

        # Timestamp / Validity Period handling
        if mti == 0: # DELIVER (SCTS 7 bytes)
            if idx + 7 > len(raw):
                return {"error": "PDU truncada en Timestamp SCTS"}
            idx += 7
        elif mti == 1: # SUBMIT (Validity Period según VPF)
            if vpf == 2: # VP relativo (1 byte)
                if idx + 1 > len(raw):
                    return {"error": "PDU truncada en VP Relativo"}
                idx += 1
            elif vpf in (1, 3): # VP absoluto o mejorado (7 bytes)
                if idx + 7 > len(raw):
                    return {"error": "PDU truncada en VP Absoluto"}
                idx += 7
        elif mti == 2: # STATUS-REPORT (SCTS 7 bytes + Discharge Time 7 bytes + Status 1 byte)
            if idx + 15 > len(raw):
                return {"error": "PDU truncada en campos STATUS-REPORT"}
            idx += 15

        if idx >= len(raw):
            return {"error": "PDU truncada antes de UDL"}

        udl = raw[idx]
        idx += 1

        # Determinar longitud en bytes de TP-UD según DCS
        is_7bit = False
        is_8bit = False
        is_ucs2 = False

        dcs_group = (dcs >> 4) & 0x0F
        if dcs_group in (0, 1, 2, 3):
            coding = (dcs >> 2) & 0x03
            if coding == 0:
                is_7bit = True
            elif coding == 1:
                is_8bit = True
            elif coding == 2:
                is_ucs2 = True
        elif dcs_group in (4, 5, 6, 7, 8):
            is_7bit = True
        elif dcs_group == 15:
            if (dcs & 0x04) == 0:
                is_7bit = True
            else:
                is_8bit = True
        else:
            is_7bit = True

        if is_7bit:
            expected_ud_bytes = (udl * 7 + 7) // 8
        else:
            expected_ud_bytes = udl

        actual_remaining_bytes = len(raw) - idx
        user_data = raw[idx : idx + expected_ud_bytes]

        anomalies = []

        # Validaciones de consistencia de longitud 3GPP
        if actual_remaining_bytes < expected_ud_bytes:
            anomalies.append({
                "vector": "Anomalía de Longitud PDU (Inconsistencia UDL)",
                "risk": "ALTO (PDU Incompleta o Parser Fuzzing / DoS)",
                "details": f"UDL declara {udl} ('{expected_ud_bytes}' bytes esperados), pero solo existen {actual_remaining_bytes} bytes en la trama."
            })
        elif actual_remaining_bytes > expected_ud_bytes + 2:
            anomalies.append({
                "vector": "Padding Trailing Anómalo en PDU",
                "risk": "MEDIO (Datos Ocultos tras TP-UD)",
                "details": f"Se encontraron {actual_remaining_bytes - expected_ud_bytes} bytes sobrantes al final de la trama PDU."
            })

        # Inspección de TP-PID (Protocol Identifier)
        if pid == 0x40:
            anomalies.append({
                "vector": "SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                "risk": "ALTO (Rastreo / Geolocalización sin Notificación al Usuario)",
                "details": f"Mensaje Tipo 0 detectado en {packet_id}. El dispositivo acopla señalización pero no alerta al usuario."
            })
        elif 0x41 <= pid <= 0x47:
            anomalies.append({
                "vector": "Comando Replace Short Message (TP-PID=0x41..0x47)",
                "risk": "MEDIO (Sobrescritura Remota de Mensajes)",
                "details": f"TP-PID=0x{pid:02X} (Replace Type {pid & 0x07}). Sobrescribe mensajes almacenados en la SIM/memoria."
            })
        elif 0x5C <= pid <= 0x5F:
            anomalies.append({
                "vector": "Telematics / Return Call Message (TP-PID=0x5C..0x5F)",
                "risk": "INFO/MEDIO (Servicios Telemáticos Especiales)",
                "details": f"TP-PID=0x{pid:02X} reservado para servicios telemáticos."
            })
        elif 0x80 <= pid <= 0xBF:
            anomalies.append({
                "vector": "SIM Data Download / USAT (TP-PID=0x80..0xBF)",
                "risk": "ALTO (Comandos Directos a Tarjeta SIM)",
                "details": f"TP-PID=0x{pid:02X} interactúa directamente con el kit de aplicaciones SIM (USAT)."
            })

        csms_info = None

        # Inspección de User Data Header (UDH)
        if udhi == 1 and len(user_data) > 0:
            udhl = user_data[0]
            if udhl + 1 > len(user_data):
                anomalies.append({
                    "vector": "UDH Malformado (UDHL Inconsistente)",
                    "risk": "CRÍTICO (Posible Vulnerabilidad de Buffer Overflow / DoS)",
                    "details": f"UDHL declara {udhl} bytes de cabecera, pero la carga útil solo contiene {len(user_data)-1} bytes."
                })
            else:
                udh_bytes = user_data[1 : 1 + udhl]
                payload_after_udh = user_data[1 + udhl:]

                u_idx = 0
                while u_idx < len(udh_bytes):
                    if u_idx + 2 > len(udh_bytes):
                        anomalies.append({
                            "vector": "IEH Malformado en UDH",
                            "risk": "MEDIO/ALTO (Estructura UDH Truncada)",
                            "details": "Truncamiento al leer el identificador de Elemento de Información (IEI)."
                        })
                        break

                    iei = udh_bytes[u_idx]
                    iedl = udh_bytes[u_idx + 1]
                    if u_idx + 2 + iedl > len(udh_bytes):
                        anomalies.append({
                            "vector": "IEDL Inconsistente en UDH",
                            "risk": "MEDIO/ALTO (Longitud de IE excede UDHL)",
                            "details": f"IEI 0x{iei:02X} declara longitud {iedl}, pero sobrepasa la cabecera UDH."
                        })
                        break

                    ied = udh_bytes[u_idx + 2 : u_idx + 2 + iedl]
                    u_idx += 2 + iedl

                    # V1 & V2: Concatenación (IEI 0x00 8-bit ref, IEI 0x08 16-bit ref)
                    if iei in (0x00, 0x08):
                        if iei == 0x08 and len(ied) >= 4:
                            ref_bytes = ied[0:2]
                            total = ied[2]
                            seq = ied[3]
                        elif iei == 0x00 and len(ied) >= 3:
                            ref_bytes = ied[0:1]
                            total = ied[1]
                            seq = ied[2]
                        else:
                            ref_bytes, total, seq = b'', 0, 0

                        ref_hex = ref_bytes.hex()
                        csms_info = (ref_hex, total, seq)

                        if total == 1 and seq == 1:
                            anomalies.append({
                                "vector": "V1 · Single Text SMS (Abuso de UDH en SMS Único)",
                                "risk": "ALTO (Canal Encubierto Confirmado en Referencia)",
                                "details": f"UDH de CSMS presente en SMS de 1 solo fragmento (total=1, seq=1). Campo referencia oculto: 0x{ref_hex}"
                            })
                        elif total > 1:
                            is_ascii = len(ref_bytes) > 0 and all(32 <= b <= 126 for b in ref_bytes)
                            if is_ascii:
                                ascii_val = ref_bytes.decode('ascii', errors='ignore')
                                anomalies.append({
                                    "vector": "V2 · CSMS Reference Number (Texto ASCII Oculto)",
                                    "risk": "ALTO (Canal Encubierto en CSMS)",
                                    "details": f"Fragmento {seq}/{total} de CSMS lleva referencia con texto ASCII oculto: '{ascii_val}' (0x{ref_hex})"
                                })

                    # V3: Picture SMS / Application Port (IEI 0x05 16-bit ports)
                    if iei == 0x05 and len(ied) >= 4:
                        dst_port = (ied[0] << 8) | ied[1]
                        src_port = (ied[2] << 8) | ied[3]
                        if dst_port == 0x158A:
                            if src_port != 0x0000:
                                anomalies.append({
                                    "vector": "V3 · Picture SMS Originator Port",
                                    "risk": "MEDIO/ALTO (Canal Oculto en Puerto de Origen)",
                                    "details": f"Picture SMS OTA (destino 0x158A) con puerto de origen manipulado: 0x{src_port:04X}"
                                })

                    # V4: IEI 0x0C EMS Sound / iMelody Object
                    if iei == 0x0C:
                        footer_idx = ied.find(b"END:IMELODY")
                        if footer_idx != -1:
                            end_pos = footer_idx + len(b"END:IMELODY")
                            extra_bytes = len(ied) - end_pos
                            if extra_bytes > 0:
                                hidden_hex = ied[end_pos:].hex()
                                anomalies.append({
                                    "vector": "V4 · Melodious Sound (Padding tras END:IMELODY en IEI 0x0C)",
                                    "risk": "CRÍTICO (Máxima Capacidad de Canal Encubierto)",
                                    "details": f"Detectados {extra_bytes} bytes ocultos tras el footer iMelody dentro del IEI 0x0C: 0x{hidden_hex}"
                                })

                # V4 Check en Carga Útil Post-UDH
                if len(payload_after_udh) > 0:
                    footer_idx = payload_after_udh.find(b"END:IMELODY")
                    if footer_idx != -1:
                        end_pos = footer_idx + len(b"END:IMELODY")
                        extra_bytes = len(payload_after_udh) - end_pos
                        if extra_bytes > 0:
                            hidden_hex = payload_after_udh[end_pos:].hex()
                            anomalies.append({
                                "vector": "V4 · Melodious Sound (Padding tras END:IMELODY)",
                                "risk": "CRÍTICO (Máxima Capacidad de Canal Encubierto)",
                                "details": f"Detectados {extra_bytes} bytes ocultos tras el footer iMelody en Carga Útil post-UDH: 0x{hidden_hex}"
                            })

        # Registrar en el analizador con estado para correlación
        self.stateful_analyzer.register_message(sender, recipient, dcs, srr_sri, csms_info, packet_id)

        result = {
            "packet_id": packet_id,
            "type": msg_type,
            "smsc": smsc_info if smsc_info else "N/A",
            "sender": sender,
            "recipient": recipient,
            "mr": mr,
            "udhi": udhi,
            "srr_sri": srr_sri,
            "pid": f"0x{pid:02X}",
            "dcs": f"0x{dcs:02X}",
            "udl": udl,
            "user_data_hex": user_data.hex(),
            "anomalies": anomalies
        }

        self.anomalies_found.extend(anomalies)
        return result

    def analyze_pdu_hex(self, pdu_hex: str, packet_id: str = "PDU") -> Dict[str, Any]:
        pdu_clean = re.sub(r'[^0-9A-Fa-f]', '', pdu_hex)
        if len(pdu_clean) < 6:
            return {"error": f"PDU demasiado corta ('{pdu_hex}')"}

        try:
            raw = bytes.fromhex(pdu_clean)
        except ValueError:
            return {"error": f"Cadena hexadecimal inválida: '{pdu_hex}'"}

        return self.analyze_pdu_bytes(raw, packet_id)

    def finalize_correlation(self) -> List[Dict[str, Any]]:
        correlated_anomalies = self.stateful_analyzer.evaluate_correlations()
        self.anomalies_found.extend(correlated_anomalies)
        return correlated_anomalies


def parse_pcap_stream(filepath: str) -> List[Tuple[str, bytes]]:
    packets = []

    with open(filepath, 'rb') as f:
        data = f.read()

    if len(data) < 24:
        return packets

    magic = data[0:4]
    if magic in (b'\xa1\xb2\xc3\xd4', b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\x3c\x4d', b'\x4d\xb2\x3c\xa1'):
        endian = '>' if magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d') else '<'
        network_type = struct.unpack(endian + 'I', data[20:24])[0]
        
        offset = 24
        pkt_cnt = 0
        while offset + 16 <= len(data):
            hdr = data[offset : offset + 16]
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + 'IIII', hdr)
            offset += 16
            if offset + incl_len > len(data):
                break
            pkt_payload = data[offset : offset + incl_len]
            offset += incl_len
            pkt_cnt += 1
            packets.extend(extract_sms_from_raw_packet(pkt_cnt, network_type, pkt_payload))

    elif magic == b'\x0a\x0d\x0d\x0a': # PCAPNG Magic (Section Header Block)
        offset = 0
        pkt_cnt = 0
        endian = '<'
        
        while offset + 8 <= len(data):
            block_type, block_len = struct.unpack(endian + 'II', data[offset : offset + 8])
            if block_len < 8 or offset + block_len > len(data):
                break
            
            block_body = data[offset + 8 : offset + block_len - 4]
            
            if block_type == 0x0A0D0D0A: # SHB
                if len(block_body) >= 4:
                    byte_order_magic = block_body[0:4]
                    if byte_order_magic == b'\x1a\x2b\x3c\x4d':
                        endian = '>'
                    else:
                        endian = '<'
            elif block_type == 0x00000006: # EPB
                if len(block_body) >= 16:
                    pkt_len = struct.unpack(endian + 'I', block_body[12:16])[0]
                    pkt_data = block_body[16 : 16 + pkt_len]
                    pkt_cnt += 1
                    packets.extend(extract_sms_from_raw_packet(pkt_cnt, 1, pkt_data))
            elif block_type == 0x00000003: # SPB
                if len(block_body) >= 4:
                    pkt_len = struct.unpack(endian + 'I', block_body[0:4])[0]
                    pkt_data = block_body[4 : 4 + pkt_len]
                    pkt_cnt += 1
                    packets.extend(extract_sms_from_raw_packet(pkt_cnt, 1, pkt_data))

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


def extract_sms_from_raw_packet(pkt_num: int, link_type: int, raw_pkt: bytes) -> List[Tuple[str, bytes]]:
    results = []
    idx = 0

    if link_type == 1: # DLT_EN10MB
        if len(raw_pkt) < 14:
            return results
        eth_type = struct.unpack('>H', raw_pkt[12:14])[0]
        idx = 14
        if eth_type == 0x8100: # VLAN 802.1Q
            eth_type = struct.unpack('>H', raw_pkt[16:18])[0]
            idx = 18
    elif link_type == 113: # DLT_LINUX_SLL
        if len(raw_pkt) < 16:
            return results
        eth_type = struct.unpack('>H', raw_pkt[14:16])[0]
        idx = 16
    else:
        eth_type = 0x0800

    proto = 0
    if eth_type == 0x0800: # IPv4
        if len(raw_pkt) < idx + 20:
            return results
        ip_hdr_len = (raw_pkt[idx] & 0x0F) * 4
        proto = raw_pkt[idx + 9]
        idx += ip_hdr_len
    elif eth_type == 0x86DD: # IPv6
        if len(raw_pkt) < idx + 40:
            return results
        proto = raw_pkt[idx + 6]
        idx += 40
    else:
        idx = 0

    if idx >= len(raw_pkt):
        return results

    l4_payload = raw_pkt[idx:]
    if proto == 17: # UDP
        if len(l4_payload) >= 8:
            src_port, dst_port, udp_len = struct.unpack('>HHH', l4_payload[:6])
            udp_data = l4_payload[8:udp_len]
            
            if (src_port == GSMTAP_PORT or dst_port == GSMTAP_PORT or udp_data.startswith(b'\x02')):
                if len(udp_data) >= 16:
                    gsmtap_hdr_len = udp_data[1] * 4
                    pdu_bytes = udp_data[gsmtap_hdr_len:]
                    if len(pdu_bytes) >= 3:
                        results.append((f"Paquete #{pkt_num} [GSMTAP UDP/{dst_port}]", pdu_bytes))

    elif proto == 6: # TCP / SMPP
        if len(l4_payload) >= 20:
            src_port, dst_port = struct.unpack('>HH', l4_payload[:4])
            tcp_hdr_len = ((l4_payload[12] >> 4) & 0x0F) * 4
            smpp_data = l4_payload[tcp_hdr_len:]
            
            if len(smpp_data) >= 16 and (src_port in SMPP_PORTS or dst_port in SMPP_PORTS):
                cmd_len, cmd_id = struct.unpack('>II', smpp_data[:8])
                if cmd_id in (0x00000004, 0x00000005): # submit_sm / deliver_sm
                    matches = re.findall(rb'([\x00-\xFF]{10,})', smpp_data[16:])
                    for m in matches:
                        if len(m) >= 5:
                            results.append((f"Paquete #{pkt_num} [SMPP TCP/{dst_port}]", m))

    if not results and len(l4_payload) >= 5:
        results.append((f"Paquete #{pkt_num} [Raw Payload]", l4_payload))

    return results


def run_self_tests() -> bool:
    print("[*] Ejecutando suite de pruebas de detección de canales ocultos...")
    detector = SMSAnomalyDetector()

    test_vectors = [
        ("V1 Single Text", "0041000B914306103254F6000019060804112F0101EDB27B1E569741E432082EAF97C561", "V1 · Single Text SMS"),
        ("V3 Picture SMS Port", "0041000B914306103254F6000418060504158A112F6D656E73616A6520646520707275656261", "V3 · Picture SMS Originator Port"),
        ("Silent SMS Type 0", "0001000B914306103254F6400000", "SMS Silencioso / Tipo 0"),
        ("V4 iMelody Padding", "0051000B914306103254F600040011020500454E443A494D454C4F445941424344", "V4 · Melodious Sound")
    ]

    all_passed = True
    for name, pdu_hex, expected_vector in test_vectors:
        res = detector.analyze_pdu_hex(pdu_hex, name)
        found = any(expected_vector in a["vector"] for a in res.get("anomalies", []))
        if found:
            print(f"  [OK] Test '{name}': Detectado correctamente.")
        else:
            print(f"  [FAIL] Test '{name}': No se detectó la anomalía esperada '{expected_vector}'.")
            all_passed = False

    return all_passed


def main():
    parser = argparse.ArgumentParser(description="Detector Avanzado de Canales Ocultos en SMS / GSM (PCAP & Hex PDU)")
    parser.add_argument("--file", "-f", help="Ruta al archivo .pcap, .pcapng o .txt con PDUs Hex")
    parser.add_argument("--pdu", "-p", help="Cadena PDU hexadecimal individual")
    parser.add_argument("--test", "-t", action="store_true", help="Ejecutar suite de pruebas unitarias internas")
    args = parser.parse_args()

    if args.test:
        success = run_self_tests()
        sys.exit(0 if success else 1)

    detector = SMSAnomalyDetector()

    if args.pdu:
        res = detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        if "error" in res:
            print(f"\n[!] Error al analizar PDU: {res['error']}")
            sys.exit(1)

        print("\n=== INFORME DE ANÁLISIS DE PDU ===")
        print(f"Tipo PDU: {res.get('type')}")
        print(f"SMSC:     {res.get('smsc')}")
        print(f"Origen:   {res.get('sender') if res.get('sender') else 'N/A'}")
        print(f"Destino:  {res.get('recipient') if res.get('recipient') else 'N/A'}")
        print(f"TP-PID:   {res.get('pid')} | TP-DCS: {res.get('dcs')} | UDL: {res.get('udl')}")

        anomalies = res.get("anomalies", [])
        if anomalies:
            print(f"\n[!] SE DETECTARON {len(anomalies)} ANOMALÍAS:")
            for a in anomalies:
                print(f"\n  * Vectores: {a['vector']}")
                print(f"    Riesgo:   {a['risk']}")
                print(f"    Detalle:  {a['details']}")
        else:
            print("\n[+] No se detectaron anomalías estructurales en esta PDU.")

        correlated = detector.finalize_correlation()
        if correlated:
            print(f"\n[!] ANOMALÍAS CORRELACIONADAS:")
            for c in correlated:
                print(f"  * {c['vector']} [{c['risk']}]: {c['details']}")

        has_severe = any("ALTO" in a["risk"] or "CRÍTICO" in a["risk"] for a in (anomalies + correlated))
        sys.exit(2 if has_severe else 0)

    elif args.file:
        print(f"[*] Analizando archivo de tráfico: {args.file}...")
        try:
            pkts = parse_pcap_stream(args.file)
            print(f"[*] Procesando {len(pkts)} tramas/stream extraídos...")
            
            analyzed_count = 0
            severe_count = 0

            for p_id, p_data in pkts:
                p_hex = p_data.hex()
                matches = re.findall(r'(?:0[0-9A-Fa-f]{2})?(?:00|01|02)[0-9A-Fa-f]{16,}', p_hex)
                if not matches:
                    matches = [p_hex]

                for m in matches:
                    res = detector.analyze_pdu_hex(m, p_id)
                    if "error" not in res:
                        analyzed_count += 1
                        anoms = res.get("anomalies", [])
                        if anoms:
                            print(f"\n[!] {p_id} -> Coincidencia PDU ({res.get('type')} PID:{res.get('pid')} DCS:{res.get('dcs')}):")
                            for a in anoms:
                                print(f"    - {a['vector']} [{a['risk']}]: {a['details']}")
                                if "ALTO" in a["risk"] or "CRÍTICO" in a["risk"]:
                                    severe_count += 1

            correlated = detector.finalize_correlation()
            if correlated:
                print(f"\n[!] ANOMALÍAS DETECTADAS POR CORRELACIÓN DE FLUJO:")
                for c in correlated:
                    print(f"    - {c['vector']} [{c['risk']}]: {c['details']}")
                    if "ALTO" in c["risk"] or "CRÍTICO" in c["risk"]:
                        severe_count += 1

            print(f"\n=== RESUMEN DE ANÁLISIS ===")
            print(f"PDUs analizadas con éxito: {analyzed_count}")
            print(f"Anomalías totales registradas: {len(detector.anomalies_found)}")
            print(f"Anomalías de riesgo ALTO/CRÍTICO: {severe_count}")

            sys.exit(2 if severe_count > 0 else 0)

        except Exception as e:
            print(f"[!] Error al procesar el archivo '{args.file}': {e}")
            sys.exit(1)

    else:
        print("[*] No se especificó archivo o PDU. Ejecutando pruebas unitarias por defecto...\n")
        run_self_tests()
        print("\nPara analizar una PDU específica: python3 detect_sms_covert_channels.py --pdu <HEX>")
        print("Para analizar un archivo PCAP/PCAPNG: python3 detect_sms_covert_channels.py --file <RUTA>")

if __name__ == "__main__":
    main()
