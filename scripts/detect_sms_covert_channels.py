#!/usr/bin/env python3
"""
Detector Avanzado de Canales Ocultos y Anomalías en Tráfico SMS / GSM PDU
Soporta:
- Capturas PCAP y PCAPNG (GSMTAP/UDP, TCP/SMPP, Ethernet/SLL).
- Autodetección de prefijo SMSC vs TPDU pura (con flags CLI --smsc / --no-smsc).
- Disección completa de mensajes SMPP submit_sm / deliver_sm (TLVs, C-strings, short_message).
- Manejo normativo de SMS-STATUS-REPORT (3GPP TS 23.040 TS 23.040 MTI=2, SCTS, DT, ST, TP-PI).
- Análisis correlacionado inter-mensaje (V5 alternancia DCS, V6 SRR/SRI sistemático, V2 CSMS ref).
- Verificación de límites 3GPP (UDL, UDHL, IEDL, TP-PID).
- Compatibilidad multiplataforma (ASCII-safe para consola Windows cp1252).
"""

import sys
import struct
import re
import argparse
from typing import List, Dict, Any, Tuple, Optional, Set
from collections import defaultdict

# Reconfigurar stdout a UTF-8 de forma segura si es posible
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
    - V6: Solicitudes sistemáticas o atípicas de informes de estado (TP-SRR / TP-SRI).
    - V2: Reutilización o patrón en números de referencia de CSMS.
    """
    def __init__(self):
        # (sender, recipient) -> list of (dcs, pdu_id, msg_type)
        self.dcs_history = defaultdict(list)
        # sender -> { 'total': int, 'srr_count': int, 'history': list of (flag, msg_type, pdu_id) }
        self.srr_history = defaultdict(lambda: {'total': 0, 'srr_count': 0, 'history': []})
        # (sender, ref_hex) -> list of (seq, total, pdu_id)
        self.csms_history = defaultdict(list)

    def register_message(self, sender: str, recipient: str, dcs: int, srr_flag: int,
                         msg_type: str, csms_info: Optional[Tuple[str, int, int]], pdu_id: str):
        snd = sender if sender else ("MO" if msg_type == "SMS-SUBMIT" else "DESCONOCIDO")
        rcp = recipient if recipient else ("MT" if msg_type == "SMS-DELIVER" else "DESCONOCIDO")

        pair_key = (snd, rcp)
        self.dcs_history[pair_key].append((dcs, pdu_id, msg_type))

        self.srr_history[snd]['total'] += 1
        self.srr_history[snd]['srr_count'] += (1 if srr_flag == 1 else 0)
        self.srr_history[snd]['history'].append((srr_flag, msg_type, pdu_id))

        if csms_info:
            ref_hex, total, seq = csms_info
            csms_key = (snd, ref_hex)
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
                        "details": f"Se detectó alternancia de TP-DCS (7-bit vs 8-bit) entre {sender} y {recipient} en mensajes: {pdu_ids}"
                    })

        # 2. Evaluar V6: Alternancia o patrón atípico de TP-SRR / TP-SRI
        for sender, stats in self.srr_history.items():
            history = stats['history']
            if len(history) >= 3:
                flags = [h[0] for h in history]
                # Detectar alternancia 0,1,0,1 o patrones no constantes
                has_zeros = 0 in flags
                has_ones = 1 in flags
                if has_zeros and has_ones:
                    pdu_ids = ", ".join(h[2] for h in history[:5])
                    flag_seq = "".join(str(f) for f in flags)
                    msg_type_str = history[0][1]
                    param_name = "TP-SRR" if msg_type_str == "SMS-SUBMIT" else "TP-SRI"
                    anomalies.append({
                        "pdu_id": f"Emisor {sender}",
                        "vector": f"V6 · Alternancia Encubierta de Banderas de Control ({param_name})",
                        "risk": "MEDIO/ALTO (Canal Encubierto en Banderas de Control)",
                        "details": f"Se detectó alternancia en {param_name} desde emisor {sender} (Secuencia: {flag_seq}) en mensajes: {pdu_ids}"
                    })

        # 3. Evaluar V2: Referencias ASCII en CSMS
        for (sender, ref_hex), parts in self.csms_history.items():
            if len(parts) >= 2:
                try:
                    ref_bytes = bytes.fromhex(ref_hex)
                    if len(ref_bytes) > 0 and all(32 <= b <= 126 for b in ref_bytes):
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
    def __init__(self, smsc_mode: str = "auto"):
        self.anomalies_found = []
        self.stateful_analyzer = StatefulSMSAnalyzer()
        self.smsc_mode = smsc_mode # "auto", "yes", "no"

    def parse_bcd_address(self, raw: bytes, start_idx: int) -> Tuple[str, int, int]:
        if start_idx >= len(raw):
            return ("", start_idx, 0)
        digits_count = raw[start_idx]
        start_idx += 1
        if digits_count == 0:
            return ("", start_idx, 0)

        if start_idx >= len(raw):
            return ("", start_idx, 0)

        toa = raw[start_idx]
        start_idx += 1
        num_bytes = (digits_count + 1) // 2

        if start_idx + num_bytes > len(raw):
            raise ValueError(f"Dirección BCD truncada (esperados {num_bytes} bytes)")

        bcd_data = raw[start_idx : start_idx + num_bytes]
        start_idx += num_bytes

        digits = []
        for b in bcd_data:
            low = b & 0x0F
            high = (b >> 4) & 0x0F
            if low <= 9:
                digits.append(str(low))
            if high <= 9:
                digits.append(str(high))

        phone_num = "".join(digits[:digits_count])
        if (toa & 0x70) == 0x10: # International number
            phone_num = "+" + phone_num

        return (phone_num, start_idx, toa)

    def detect_smsc_prefix(self, raw: bytes) -> Tuple[bool, int, str]:
        if self.smsc_mode == "no":
            return (False, 0, "")
        if self.smsc_mode == "yes":
            if len(raw) > 0:
                l = raw[0]
                if l == 0:
                    return (True, 1, "Ninguno (0x00)")
                elif 1 <= l <= len(raw) - 1:
                    try:
                        addr, next_i, _ = self.parse_bcd_address(raw, 0)
                        return (True, next_i, addr)
                    except Exception:
                        return (True, 1 + l, f"SMSC Len {l}")
            return (False, 0, "")

        # Autodetección "auto"
        if len(raw) < 3:
            return (False, 0, "")

        smsc_len = raw[0]
        if smsc_len == 0:
            # Si raw[0]==0, comprobar si raw[1] es un número de dígitos (<=0x14) y raw[2] es TOA (>=0x80)
            if len(raw) >= 3 and (raw[2] & 0x80) != 0 and raw[1] <= 0x14:
                return (False, 0, "") # TPDU pura SMS-DELIVER empezando por 0x00
            return (True, 1, "Ninguno (0x00)")

        if 1 <= smsc_len <= 12 and 1 + smsc_len < len(raw):
            toa_byte = raw[1]
            if (toa_byte & 0x80) != 0:
                tp_first = raw[1 + smsc_len]
                if (tp_first & 0x03) in (0, 1, 2):
                    try:
                        addr, next_i, _ = self.parse_bcd_address(raw, 0)
                        return (True, next_i, addr)
                    except Exception:
                        return (True, 1 + smsc_len, f"SMSC Len {smsc_len}")

        return (False, 0, "")

    def analyze_pdu_bytes(self, raw: bytes, packet_id: str = "PDU") -> Dict[str, Any]:
        if len(raw) < 3:
            return {"error": "PDU demasiado corta (menos de 3 bytes)"}

        idx = 0
        has_smsc, smsc_offset, smsc_info = self.detect_smsc_prefix(raw)
        idx = smsc_offset

        if idx >= len(raw):
            return {"error": "PDU truncada tras cabecera SMSC"}

        first_octet = raw[idx]
        idx += 1

        mti = first_octet & 0x03 # 00=DELIVER, 01=SUBMIT, 10=STATUS-REPORT
        udhi = (first_octet >> 6) & 0x01
        srr_sri = (first_octet >> 5) & 0x01
        vpf = (first_octet >> 3) & 0x03

        if mti == 1:
            msg_type = "SMS-SUBMIT"
        elif mti == 0:
            msg_type = "SMS-DELIVER"
        elif mti == 2:
            msg_type = "SMS-STATUS-REPORT"
        else:
            return {"error": f"Tipo de mensaje MTI={mti} reservado/no soportado"}

        mr = None
        sender = ""
        recipient = ""

        try:
            if mti == 1: # SMS-SUBMIT
                if idx >= len(raw):
                    return {"error": "PDU truncada en MR (SMS-SUBMIT)"}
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
        except ValueError as e:
            return {"error": f"Error al parsear dirección PDU: {e}"}

        # Parseo específico por MTI
        pid = 0
        dcs = 0
        udl = 0
        user_data = b""
        anomalies = []

        if mti in (0, 1): # SMS-DELIVER o SMS-SUBMIT
            if idx + 2 > len(raw):
                return {"error": "PDU truncada antes de PID/DCS"}

            pid = raw[idx]
            dcs = raw[idx + 1]
            idx += 2

            # Handling TimeStamp / Validity Period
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

            if idx >= len(raw):
                return {"error": "PDU truncada antes de UDL"}

            udl = raw[idx]
            idx += 1

            # Calcular longitud en bytes según DCS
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

            if actual_remaining_bytes < expected_ud_bytes:
                anomalies.append({
                    "vector": "Anomalía de Longitud PDU (Inconsistencia UDL)",
                    "risk": "ALTO (PDU Incompleta o Parser Fuzzing / DoS)",
                    "details": f"UDL declara {udl} ('{expected_ud_bytes}' bytes esperados), pero solo existen {actual_remaining_bytes} bytes."
                })
            elif actual_remaining_bytes > expected_ud_bytes + 2:
                anomalies.append({
                    "vector": "Padding Trailing Anómalo en PDU",
                    "risk": "MEDIO (Datos Ocultos tras TP-UD)",
                    "details": f"Se encontraron {actual_remaining_bytes - expected_ud_bytes} bytes sobrantes al final de la trama PDU."
                })

        elif mti == 2: # SMS-STATUS-REPORT (3GPP TS 23.040 9.2.2.3)
            if idx + 15 > len(raw):
                return {"error": "PDU truncada en campos obligatorios SCTS/DT/ST de STATUS-REPORT"}
            # SCTS (7) + DT (7) + ST (1)
            idx += 15

            if idx < len(raw):
                tp_pi = raw[idx]
                idx += 1
                has_pid = (tp_pi & 0x01) != 0
                has_dcs = (tp_pi & 0x02) != 0
                has_udl = (tp_pi & 0x04) != 0

                if has_pid and idx < len(raw):
                    pid = raw[idx]; idx += 1
                if has_dcs and idx < len(raw):
                    dcs = raw[idx]; idx += 1
                if has_udl and idx < len(raw):
                    udl = raw[idx]; idx += 1
                    user_data = raw[idx:]

        # Inspección de TP-PID (Protocol Identifier)
        if pid == 0x40:
            anomalies.append({
                "vector": "SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                "risk": "ALTO (Rastreo / Geolocalización sin Notificación al Usuario)",
                "details": f"Mensaje Tipo 0 detectado en {packet_id}. El dispositivo acopla señalización pero no alerta al usuario."
            })
        elif 0x41 <= pid <= 0x47:
            anomalies.append({
                "vector": f"Comando Replace Short Message Type {pid & 0x07} (TP-PID={hex(pid)})",
                "risk": "MEDIO (Reemplazo Silencioso de Mensaje Anterior)",
                "details": f"Comando de reemplazo de mensaje en memoria detectado (TP-PID={hex(pid)})."
            })
        elif 0x5C <= pid <= 0x5F:
            anomalies.append({
                "vector": f"Telemetría / Servicio Oscuro Telemático (TP-PID={hex(pid)})",
                "risk": "MEDIO (Tráfico Telemático No Convencional)",
                "details": f"Mensaje de servicio telemático/fax detectado (TP-PID={hex(pid)})."
            })
        elif 0x80 <= pid <= 0xBF:
            anomalies.append({
                "vector": f"Comando Directo SIM / USAT (TP-PID={hex(pid)})",
                "risk": "ALTO (Mensaje Dirigido a la Tarjeta SIM)",
                "details": f"Mensaje dirigido directamente al Toolkit de la Tarjeta SIM (TP-PID={hex(pid)})."
            })

        # Inspección de UDH (User Data Header) si UDHI == 1
        csms_info = None
        if udhi == 1 and len(user_data) > 0:
            udhl = user_data[0]
            if udhl > len(user_data) - 1:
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
                    if u_idx >= len(udh_bytes):
                        break
                    iei = udh_bytes[u_idx]
                    if u_idx + 1 >= len(udh_bytes):
                        anomalies.append({
                            "vector": "IEH Malformado en UDH",
                            "risk": "MEDIO/ALTO (Estructura UDH Truncada)",
                            "details": "Truncamiento al leer el identificador de Elemento de Información (IEI)."
                        })
                        break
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
        self.stateful_analyzer.register_message(sender, recipient, dcs, srr_sri, msg_type, csms_info, packet_id)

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


def parse_smpp_pdu(smpp_data: bytes) -> Optional[Dict[str, Any]]:
    """
    Parsea correctamente una trama SMPP (submit_sm o deliver_sm).
    """
    if len(smpp_data) < 16:
        return None

    cmd_len, cmd_id, cmd_status, seq_num = struct.unpack('>IIII', smpp_data[:16])
    if cmd_id not in (0x00000004, 0x00000005): # submit_sm o deliver_sm
        return None

    idx = 16
    def read_cstring(data: bytes, cur: int) -> Tuple[str, int]:
        end = data.find(b'\x00', cur)
        if end == -1:
            return ("", len(data))
        return (data[cur:end].decode('latin-1', errors='ignore'), end + 1)

    try:
        service_type, idx = read_cstring(smpp_data, idx)
        src_ton = smpp_data[idx]; idx += 1
        src_npi = smpp_data[idx]; idx += 1
        source_addr, idx = read_cstring(smpp_data, idx)
        dst_ton = smpp_data[idx]; idx += 1
        dst_npi = smpp_data[idx]; idx += 1
        destination_addr, idx = read_cstring(smpp_data, idx)
        esm_class = smpp_data[idx]; idx += 1
        protocol_id = smpp_data[idx]; idx += 1
        priority_flag = smpp_data[idx]; idx += 1
        schedule_delivery_time, idx = read_cstring(smpp_data, idx)
        validity_period, idx = read_cstring(smpp_data, idx)
        registered_delivery = smpp_data[idx]; idx += 1
        replace_if_present_flag = smpp_data[idx]; idx += 1
        data_coding = smpp_data[idx]; idx += 1
        sm_default_msg_id = smpp_data[idx]; idx += 1
        sm_length = smpp_data[idx]; idx += 1

        short_message = smpp_data[idx : idx + sm_length]
        idx += sm_length

        # Parsear TLVs opcionales si existen
        tlvs = {}
        while idx + 4 <= len(smpp_data):
            t_tag, t_len = struct.unpack('>HH', smpp_data[idx : idx + 4])
            idx += 4
            if idx + t_len > len(smpp_data):
                break
            t_val = smpp_data[idx : idx + t_len]
            idx += t_len
            tlvs[t_tag] = t_val

        # Si sm_length es 0, buscar TLV message_payload (0x0424)
        if sm_length == 0 and 0x0424 in tlvs:
            short_message = tlvs[0x0424]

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
            "short_message": short_message
        }
    except Exception:
        return None


def is_valid_gsmtap_header(udp_data: bytes, src_port: int, dst_port: int) -> bool:
    if len(udp_data) < 16:
        return False
    if src_port == GSMTAP_PORT or dst_port == GSMTAP_PORT:
        return udp_data[0] == 0x02 and udp_data[1] >= 4
    version = udp_data[0]
    hdr_len_words = udp_data[1]
    msg_type = udp_data[2]
    return version == 0x02 and hdr_len_words >= 4 and (hdr_len_words * 4) <= len(udp_data) and 1 <= msg_type <= 15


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

            if is_valid_gsmtap_header(udp_data, src_port, dst_port):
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
                smpp_parsed = parse_smpp_pdu(smpp_data)
                if smpp_parsed:
                    # Pasar la carga útil parseada
                    results.append((f"Paquete #{pkt_num} [SMPP TCP/{dst_port}]", smpp_parsed))

    if not results and len(l4_payload) >= 5:
        results.append((f"Paquete #{pkt_num} [Raw Payload]", l4_payload))

    return results


def run_self_tests() -> bool:
    print("[*] Ejecutando suite de pruebas de detección de canales ocultos...")
    detector = SMSAnomalyDetector(smsc_mode="auto")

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

    # Test extra para TPDU pura sin SMSC (SMS-DELIVER starting with 0x00)
    tpdu_deliv = "400B914306103254F600002010511010100019060804112F0101EDB27B1E569741E432082EAF97C561"
    res_tpdu = detector.analyze_pdu_hex(tpdu_deliv, "TPDU_DELIVER")
    if res_tpdu.get("type") == "SMS-DELIVER" and any("V1" in a["vector"] for a in res_tpdu.get("anomalies", [])):
        print("  [OK] Test 'Pure TPDU DELIVER ohne SMSC': Detectado correctamente.")
    else:
        print(f"  [FAIL] Test 'Pure TPDU DELIVER ohne SMSC': Falló autodetector ({res_tpdu}).")
        all_passed = False

    # Test extra para STATUS-REPORT (MTI=2)
    sr_pdu = "0002010B914306103254F6201015101010002010151010100000"
    res_sr = detector.analyze_pdu_hex(sr_pdu, "STATUS_REPORT")
    if res_sr.get("type") == "SMS-STATUS-REPORT":
        print("  [OK] Test 'SMS-STATUS-REPORT MTI=2': Parseado correctamente sin errores.")
    else:
        print(f"  [FAIL] Test 'SMS-STATUS-REPORT MTI=2': Falló al parsear ({res_sr}).")
        all_passed = False

    return all_passed


def main():
    parser = argparse.ArgumentParser(description="Detector Avanzado de Canales Ocultos en SMS / GSM (PCAP & Hex PDU)")
    parser.add_argument("--file", "-f", help="Ruta al archivo .pcap, .pcapng o .txt con PDUs Hex")
    parser.add_argument("--pdu", "-p", help="Cadena PDU hexadecimal individual")
    parser.add_argument("--smsc", choices=["auto", "yes", "no"], default="auto", help="Modo de prefijo SMSC (auto, yes, no)")
    parser.add_argument("--test", "-t", action="store_true", help="Ejecutar suite de pruebas unitarias internas")
    args = parser.parse_args()

    if args.test:
        success = run_self_tests()
        sys.exit(0 if success else 1)

    detector = SMSAnomalyDetector(smsc_mode=args.smsc)

    if args.pdu:
        res = detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        detector.finalize_correlation()
        print("\n=== INFORME DE ANÁLISIS PDU ===")
        print(f"Tipo: {res.get('type')}, SMSC: {res.get('smsc')}, Emisor: {res.get('sender')}, Receptor: {res.get('recipient')}")
        print(f"TP-PID: {res.get('pid')}, TP-DCS: {res.get('dcs')}, UDL: {res.get('udl')}")
        anoms = res.get("anomalies", []) + detector.anomalies_found[len(res.get("anomalies", [])):]
        if not anoms:
            print("[+] No se detectaron anomalías en la PDU.")
        for a in anoms:
            print(f"\n[!] ANOMALÍA DETECTADA: {a['vector']}")
            print(f"    Riesgo: {a['risk']}")
            print(f"    Detalle: {a['details']}")

    elif args.file:
        print(f"[*] Analizando archivo de tráfico: {args.file}...")
        try:
            items = parse_pcap_stream(args.file)
            print(f"[*] Procesando {len(items)} tramas/stream extraídos...")
            analyzed_count = 0
            severe_anomalies_count = 0

            for p_id, item in items:
                if isinstance(item, dict): # Trama SMPP parseada
                    smpp_dict = item
                    # Crear PDU sintética o registrar directamente
                    msg_type = smpp_dict["type"]
                    snd = smpp_dict["sender"]
                    rcp = smpp_dict["recipient"]
                    dcs = smpp_dict["dcs"]
                    pid = smpp_dict["pid"]
                    udhi = smpp_dict["udhi"]
                    srr = smpp_dict["srr"]
                    short_msg = smpp_dict["short_message"]

                    detector.stateful_analyzer.register_message(snd, rcp, dcs, srr, msg_type, None, p_id)
                    analyzed_count += 1
                else:
                    raw_bytes = item
                    res = detector.analyze_pdu_bytes(raw_bytes, p_id)
                    if "error" not in res:
                        analyzed_count += 1
                        anoms = res.get("anomalies", [])
                        if any(a["risk"].startswith("ALTO") or a["risk"].startswith("CRÍTICO") or a["risk"].startswith("MEDIO") for a in anoms):
                            severe_anomalies_count += len(anoms)
                            print(f"\n[!] {p_id} -> Coincidencia PDU ({res['type']} PID:{res['pid']} DCS:{res['dcs']}):")
                            for a in anoms:
                                print(f"    - {a['vector']} [{a['risk']}]: {a['details']}")

            # Finalizar correlaciones con estado
            corr_anoms = detector.finalize_correlation()
            if corr_anoms:
                print("\n=== ANOMALÍAS DETECTADAS POR CORRELACIÓN DE FLUJO ===")
                for ca in corr_anoms:
                    severe_anomalies_count += 1
                    print(f"[!] {ca['pdu_id']} -> {ca['vector']} [{ca['risk']}]: {ca['details']}")

            print(f"\n=== RESUMEN DE ANÁLISIS ===")
            print(f"PDUs analizadas con éxito: {analyzed_count}")
            print(f"Anomalías totales registradas: {len(detector.anomalies_found)}")
            print(f"Anomalías de riesgo ALTO/CRÍTICO: {severe_anomalies_count}")

            if severe_anomalies_count > 0:
                sys.exit(2)
            else:
                sys.exit(0)

        except Exception as e:
            print(f"[!] Error crítico al procesar el archivo: {e}")
            sys.exit(1)
    else:
        # Ejecutar suite de pruebas si no se pasan argumentos
        success = run_self_tests()
        sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
