#!/usr/bin/env python3
"""
Detector avanzado de canales ocultos y anomalías en tráfico SMS / GSM PDU.

Soporta:
- Capturas PCAP (microsegundos/nanosegundos, LE/BE) y PCAPNG (LE/BE, IDB/EPB/SPB).
- Enlaces Ethernet/VLAN, Linux SLL/SLL2, raw IP y paquetes GSMTAP (UDP/4729).
- Autodetección de prefijo SMSC frente a TPDU pura (flags --smsc / --no-smsc).
- Disección de mensajes SMPP submit_sm / deliver_sm, incluyendo short_message
  y message_payload (TLV 0x0424).
- Manejo de SMS-SUBMIT, SMS-DELIVER y SMS-STATUS-REPORT (3GPP TS 23.040).
- Análisis correlacionado inter-mensaje (V5 alternancia DCS, V6 SRR/SRI, V2 CSMS).
- Verificación de límites 3GPP (UDL, UDHL, IEDL, TP-PID, DCS, CSMS).
- Compatibilidad multiplataforma (ASCII-safe en consola Windows).
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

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
    anomalies = info['anomalies']
    if not user_data:
        _add_anomaly(anomalies,
                     "UDHI=1 sin UDH (TP-UD vacío)",
                     "ALTO (Cabecera Declarada pero Ausente)",
                     "El bit TP-UDHI está activo pero TP-UD no contiene ni siquiera UDHL.")
        return info

    udhl = user_data[0]
    info['present'] = True
    info['udhl'] = udhl
    if udhl > len(user_data) - 1:
        _add_anomaly(anomalies,
                     "UDH Malformado (UDHL Inconsistente)",
                     "CRÍTICO (Posible Vulnerabilidad de Buffer Overflow / DoS)",
                     f"UDHL declara {udhl} bytes de cabecera, pero la carga útil solo contiene {len(user_data) - 1} bytes.")
        return info

    info['valid'] = True
    udh_bytes = user_data[1:1 + udhl]
    info['payload_after'] = user_data[1 + udhl:]

    u_idx = 0
    while u_idx < len(udh_bytes):
        if u_idx + 1 >= len(udh_bytes):
            _add_anomaly(anomalies,
                         "IEH Malformado en UDH",
                         "MEDIO/ALTO (Estructura UDH Truncada)",
                         "Truncamiento al leer el identificador de Elemento de Información (IEI).")
            break
        iei = udh_bytes[u_idx]
        iedl = udh_bytes[u_idx + 1]
        if u_idx + 2 + iedl > len(udh_bytes):
            _add_anomaly(anomalies,
                         "IEDL Inconsistente en UDH",
                         "MEDIO/ALTO (Longitud de IE excede UDHL)",
                         f"IEI 0x{iei:02X} declara longitud {iedl}, pero sobrepasa la cabecera UDH.")
            break
        ied = udh_bytes[u_idx + 2:u_idx + 2 + iedl]
        info['ies'].append({'iei': iei, 'iedl': iedl, 'ied': ied})
        u_idx += 2 + iedl
    return info


class StatefulSMSAnalyzer:
    """Correlación con estado: V5 (DCS), V6 (SRR/SRI) y V2 (refs CSMS).

    Para SMS-SUBMIT sin identidad de emisor no se pueden mezclar mensajes de
    usuarios distintos: cada SUBMIT sin emisor usa una clave de flujo única,
    de modo que no genera falsas correlaciones V5/V6 entre usuarios.
    """

    def __init__(self):
        self.dcs_history = defaultdict(list)
        self.srr_history = defaultdict(lambda: {'total': 0, 'flag_count': 0, 'history': []})
        self.csms_history = defaultdict(list)

    def register_message(self, sender: str, recipient: str, dcs: int,
                         srr_flag: Optional[int], msg_type: str,
                         csms_info: Optional[Tuple[str, int, int]], pdu_id: str):
        sender_id = sender if sender else None
        recipient_id = recipient if recipient else None

        # V5: solo se correlaciona un flujo si hay identidad de emisor; un
        # SMS-SUBMIT sin emisor no permite atribuir dos PDUs al mismo usuario.
        if sender_id:
            flow_key = (sender_id, recipient_id or "DESCONOCIDO")
        else:
            flow_key = ("SIN_EMISOR", pdu_id)
        pair_sender, pair_recipient = flow_key
        self.dcs_history[flow_key].append((dcs, pdu_id, msg_type))

        # V6: solo SMS-SUBMIT (TP-SRR) y SMS-DELIVER (TP-SRI). En un
        # SMS-STATUS-REPORT el bit 5 es TP-MMS y no es una solicitud SRR/SRI.
        if srr_flag is not None and msg_type in ("SMS-SUBMIT", "SMS-DELIVER"):
            if sender_id:
                srr_key = (sender_id, msg_type)
            else:
                srr_key = ("SIN_EMISOR", pdu_id)
            stats = self.srr_history[srr_key]
            stats['total'] += 1
            stats['flag_count'] += 1 if srr_flag == 1 else 0
            stats['history'].append((srr_flag, msg_type, pdu_id))

        if csms_info:
            ref_hex, total, seq = csms_info
            # Para SUBMIT sin OA se usa el destino como identidad de flujo.
            csms_sender = sender if sender else f"MO->{recipient or 'DESCONOCIDO'}"
            self.csms_history[(csms_sender, ref_hex)].append((seq, total, pdu_id))

    def evaluate_correlations(self) -> List[Dict[str, Any]]:
        anomalies: List[Dict[str, Any]] = []

        # 1. V5: alternancia de codificación (7-bit / 8-bit / UCS-2) en un flujo.
        for (sender, recipient), history in self.dcs_history.items():
            if len(history) >= 2 and sender != "SIN_EMISOR":
                families = []
                for dcs, _pdu_id, _mt in history:
                    families.append(classify_dcs(dcs)['codec'])
                if len(set(families)) >= 2:
                    dcs_hex = ", ".join(f"0x{d[0]:02X}({classify_dcs(d[0])['codec']})" for d in history[:6])
                    pdu_ids = ", ".join(d[1] for d in history[:5])
                    anomalies.append({
                        "pdu_id": f"Flujo {sender}->{recipient}",
                        "vector": "V5 · Alternancia Encubierta de Codificación (TP-DCS)",
                        "risk": "ALTO (Canal Encubierto Detectado por Correlación)",
                        "details": f"Se detectó alternancia de codificación TP-DCS ({', '.join(sorted(set(families)))}) entre {sender} y {recipient} en mensajes: {pdu_ids}. Valores: {dcs_hex}"
                    })

        # 2. V6: alternancia de TP-SRR (SUBMIT) o TP-SRI (DELIVER).
        for (sender, msg_type), stats in self.srr_history.items():
            history = stats['history']
            if len(history) >= 3 and sender != "SIN_EMISOR":
                flags = [h[0] for h in history]
                if 0 in flags and 1 in flags:
                    pdu_ids = ", ".join(h[2] for h in history[:5])
                    flag_seq = "".join(str(f) for f in flags)
                    param_name = "TP-SRR" if msg_type == "SMS-SUBMIT" else "TP-SRI"
                    anomalies.append({
                        "pdu_id": f"Emisor {sender}",
                        "vector": f"V6 · Alternancia Encubierta de Banderas de Control ({param_name})",
                        "risk": "MEDIO/ALTO (Canal Encubierto en Banderas de Control)",
                        "details": f"Se detectó alternancia en {param_name} desde emisor {sender} (Secuencia: {flag_seq}) en mensajes: {pdu_ids}"
                    })

        # 3. V2: referencias ASCII en CSMS (correlación entre fragmentos).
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
    # Inspección semántica (PID, UDH, V1-V4)
    # ------------------------------------------------------------------
    def _inspect_semantics(self, pid: int, dcs: int, udhi: int, user_data: bytes,
                           msg_type: str, mti: int, packet_id: str
                           ) -> Tuple[List[Dict[str, str]], Optional[Tuple[str, int, int]], Dict[str, Any]]:
        anomalies: List[Dict[str, str]] = []

        # TP-PID (3GPP TS 23.040, 9.2.3.9)
        if pid == 0x40:
            if mti == 0:
                _add_anomaly(anomalies,
                             "SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                             "ALTO (Rastreo / Geolocalización sin Notificación al Usuario)",
                             f"Mensaje Tipo 0 SMS-DELIVER detectado en {packet_id}. El dispositivo acopla señalización pero no alerta al usuario.")
            elif mti == 1:
                _add_anomaly(anomalies,
                             "TP-PID Tipo 0 en SMS-SUBMIT (inusual)",
                             "MEDIO (Tipo 0 fuera de dirección MT)",
                             f"TP-PID=0x40 en SMS-SUBMIT ({packet_id}). El comportamiento Tipo 0 se define al recibir en el ME; su uso en MO es inusual.")
            else:
                _add_anomaly(anomalies,
                             "TP-PID Tipo 0 en SMS-STATUS-REPORT (inusual)",
                             "MEDIO (Tipo 0 fuera de dirección MT)",
                             f"TP-PID=0x40 en SMS-STATUS-REPORT ({packet_id}).")
        elif 0x41 <= pid <= 0x47:
            _add_anomaly(anomalies,
                         f"Comando Replace Short Message Type {pid - 0x40} (TP-PID=0x{pid:02X})",
                         "MEDIO (Reemplazo Silencioso de Mensaje Anterior)",
                         f"Comando de reemplazo de mensaje en memoria detectado (TP-PID=0x{pid:02X}).")
        elif pid == 0x48:
            _add_anomaly(anomalies,
                         "Device Triggering Short Message (TP-PID=0x48)",
                         "MEDIO/ALTO (Disparo Remoto de Dispositivo)",
                         f"Mensaje de disparo de dispositivo IoT detectado (TP-PID=0x48) en {packet_id}.")
        elif pid == 0x5E:
            _add_anomaly(anomalies,
                         "Enhanced Message Service Obsoleto (TP-PID=0x5E)",
                         "MEDIO (Formato Heredado con Posible Contenido Oculto)",
                         f"TP-PID=0x5E (EMS obsoleto) detectado en {packet_id}.")
        elif pid == 0x5F:
            _add_anomaly(anomalies,
                         "Return Call Message (TP-PID=0x5F)",
                         "MEDIO (Mensaje de Servicio No Convencional)",
                         f"TP-PID=0x5F (Return Call Message) detectado en {packet_id}.")
        elif pid == 0x7C:
            _add_anomaly(anomalies,
                         "ANSI-136 R-DATA (TP-PID=0x7C)",
                         "MEDIO (Datos de Servicio Heredado)",
                         f"TP-PID=0x7C (ANSI-136 R-DATA) detectado en {packet_id}.")
        elif pid == 0x7D:
            _add_anomaly(anomalies,
                         "ME Data download (TP-PID=0x7D)",
                         "ALTO (Descarga de Datos Directa al Terminal)",
                         f"TP-PID=0x7D (ME Data download) detectado en {packet_id}.")
        elif pid == 0x7E:
            _add_anomaly(anomalies,
                         "ME De-personalization Short Message (TP-PID=0x7E)",
                         "ALTO (Despersonalización del Terminal)",
                         f"TP-PID=0x7E (ME De-personalization) detectado en {packet_id}.")
        elif pid == 0x7F:
            _add_anomaly(anomalies,
                         "(U)SIM Data download (TP-PID=0x7F)",
                         "ALTO (Mensaje Dirigido a la Tarjeta SIM por OTA)",
                         f"TP-PID=0x7F ((U)SIM Data download) detectado en {packet_id}; carga dirigida a la SIM.")
        elif 0x80 <= pid <= 0xBF:
            _add_anomaly(anomalies,
                         f"TP-PID reservado (0x80–0xBF): 0x{pid:02X}",
                         "MEDIO (Valor de Protocolo Reservado)",
                         f"TP-PID=0x{pid:02X} pertenece al rango reservado 0x80–0xBF (no es un comando SIM/USAT).")

        udh_info = dissect_udh(user_data) if udhi == 1 else {
            'present': False, 'valid': True, 'udhl': 0, 'ies': [],
            'payload_after': b'', 'anomalies': []
        }
        if udhi == 1:
            anomalies.extend(udh_info['anomalies'])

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
                            _add_anomaly(anomalies,
                                         "IE de Concatenación 16-bit Malformada (IEI 0x08)",
                                         "MEDIO/ALTO (Estructura UDH Inválida)",
                                         f"IEI 0x08 requiere IEDL=4, pero declara IEDL={iedl}.")
                        else:
                            ref_bytes = ied[0:2]
                            total = ied[2]
                            seq = ied[3]
                    else:
                        if iedl != 3:
                            valid_ie = False
                            _add_anomaly(anomalies,
                                         "IE de Concatenación 8-bit Malformada (IEI 0x00)",
                                         "MEDIO/ALTO (Estructura UDH Inválida)",
                                         f"IEI 0x00 requiere IEDL=3, pero declara IEDL={iedl}.")
                        else:
                            ref_bytes = ied[0:1]
                            total = ied[1]
                            seq = ied[2]

                    if valid_ie:
                        ref_hex = ref_bytes.hex()
                        csms_info = (ref_hex, total, seq)
                        if total == 0 or seq == 0 or seq > total:
                            _add_anomaly(anomalies,
                                         "CSMS Malformado (total/seq inválidos)",
                                         "ALTO (Corrupto o Fuzzing de UDH)",
                                         f"UDH CSMS con valores inválidos total={total}, seq={seq}, referencia=0x{ref_hex}.")
                        elif total == 1 and seq == 1:
                            _add_anomaly(anomalies,
                                         "V1 · Single Text SMS (Abuso de UDH en SMS Único)",
                                         "ALTO (Canal Encubierto Confirmado en Referencia)",
                                         f"UDH de CSMS presente en SMS de 1 solo fragmento (total=1, seq=1). Campo referencia oculto: 0x{ref_hex}")
                        elif total > 1:
                            if clean_ascii(ref_bytes):
                                ascii_val = ref_bytes.decode('ascii', errors='ignore')
                                _add_anomaly(anomalies,
                                             "V2 · CSMS Reference Number (Texto ASCII Oculto)",
                                             "ALTO (Canal Encubierto en CSMS)",
                                             f"Fragmento {seq}/{total} de CSMS lleva referencia con texto ASCII oculto: '{ascii_val}' (0x{ref_hex})")

                # V3: Picture SMS (puertos 16 bits, destino 0x158A)
                if iei == 0x05:
                    if iedl != 4:
                        _add_anomaly(anomalies,
                                     "IE de Puertos 16-bit Malformada (IEI 0x05)",
                                     "MEDIO (Estructura UDH Inválida)",
                                     f"IEI 0x05 requiere IEDL=4, pero declara IEDL={iedl}.")
                    else:
                        dst_port = (ied[0] << 8) | ied[1]
                        src_port = (ied[2] << 8) | ied[3]
                        if dst_port == 0x158A and src_port != 0x0000:
                            _add_anomaly(anomalies,
                                         "V3 · Picture SMS Originator Port",
                                         "MEDIO/ALTO (Canal Oculto en Puerto de Origen)",
                                         f"Picture SMS OTA (destino 0x158A) con puerto de origen manipulado: 0x{src_port:04X}")

                # V4: IEI 0x0C EMS Sound / iMelody Object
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

            # V4: datos ocultos tras END:IMELODY en la carga posterior al UDH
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
            if actual < expected:
                length_ok = False
                _add_anomaly(anomalies,
                             "Anomalía de Longitud PDU (Inconsistencia UDL)",
                             "ALTO (PDU Incompleta o Parser Fuzzing / DoS)",
                             f"UDL declara {udl} ('{expected}' bytes esperados), pero solo existen {actual} bytes.")
            elif actual > expected:
                length_ok = False
                _add_anomaly(anomalies,
                             "Inconsistencia UDL (bytes sobrantes tras TP-UD)",
                             "MEDIO (Datos Ocultos / Padding Anómalo)",
                             f"UDL declara {udl} ({expected} bytes esperados), pero existen {actual} bytes; {actual - expected} bytes sobrantes al final de la PDU.")
            exact_length = (actual == expected)

        else:  # SMS-STATUS-REPORT
            if idx + 15 > len(raw):
                return ({"error": "PDU truncada en campos obligatorios SCTS/DT/ST de STATUS-REPORT"}, None)
            idx += 15  # SCTS (7) + DT (7) + ST (1)
            has_pid = has_dcs = has_udl = False
            if idx < len(raw):
                tp_pi = raw[idx]
                idx += 1
                if tp_pi & 0xF8:
                    _add_anomaly(anomalies,
                                 "TP-PI con bits reservados en STATUS-REPORT",
                                 "MEDIO (Cabecera de Parámetros Inválida)",
                                 f"TP-PI=0x{tp_pi:02X} activa bits reservados 7..3.")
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
                if actual < expected:
                    length_ok = False
                    _add_anomaly(anomalies,
                                 "Anomalía de Longitud PDU (Inconsistencia UDL en STATUS-REPORT)",
                                 "ALTO (PDU Incompleta o Parser Fuzzing / DoS)",
                                 f"TP-UDL declara {udl} ({expected} bytes esperados), pero solo existen {actual} bytes.")
                elif actual > expected:
                    length_ok = False
                    _add_anomaly(anomalies,
                                 "Inconsistencia UDL (bytes sobrantes en STATUS-REPORT)",
                                 "MEDIO (Datos Ocultos / Padding Anómalo)",
                                 f"TP-UDL declara {udl} ({expected} bytes esperados), pero existen {actual} bytes; {actual - expected} bytes sobrantes.")
                exact_length = (actual == expected)
            else:
                if idx < len(raw):
                    length_ok = False
                    _add_anomaly(anomalies,
                                 "Datos Sobrantes tras STATUS-REPORT sin TP-UDL",
                                 "MEDIO (Datos Ocultos / Padding Anómalo)",
                                 f"Existen {len(raw) - idx} bytes tras los campos obligatorios sin TP-PI que declare TP-UDL.")
                exact_length = (idx == len(raw))

        # Semántica PID / UDH / V1-V4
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


def _is_severe_risk(risk: str) -> bool:
    return risk.startswith("ALTO") or risk.startswith("CRÍTICO")


def run_self_tests() -> bool:
    print("[*] Ejecutando suite de pruebas de detección de canales ocultos...")
    detector = SMSAnomalyDetector(smsc_mode="auto")

    test_vectors = [
        ("V1 Single Text", "0041000B914306103254F6000019060804112F0101EDB27B1E569741E432082EAF97C561", "V1 · Single Text SMS"),
        ("V3 Picture SMS Port", "0041000B914306103254F6000418060504158A112F6D656E73616A6520646520707275656261", "V3 · Picture SMS Originator Port"),
        ("Silent SMS Type 0 MT", "00000B914306103254F640006221512143658000", "SMS Silencioso / Tipo 0"),
        ("V4 iMelody Padding", "0051000B914306103254F600040011020500454E443A494D454C4F445941424344", "V4 · Melodious Sound")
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

    tpdu_deliv = "400B914306103254F600002010511010100019060804112F0101EDB27B1E569741E432082EAF97C561"
    res_tpdu = detector.analyze_pdu_hex(tpdu_deliv, "TPDU_DELIVER")
    if res_tpdu.get("type") == "SMS-DELIVER" and any("V1" in a["vector"] for a in res_tpdu.get("anomalies", [])):
        print("  [OK] Test 'Pure TPDU DELIVER ohne SMSC': Detectado correctamente.")
    else:
        print(f"  [FAIL] Test 'Pure TPDU DELIVER ohne SMSC': Falló autodetección ({res_tpdu}).")
        all_passed = False

    sr_pdu = "0002010B914306103254F6201015101010002010151010100000"
    res_sr = detector.analyze_pdu_hex(sr_pdu, "STATUS_REPORT")
    if res_sr.get("type") == "SMS-STATUS-REPORT":
        print("  [OK] Test 'SMS-STATUS-REPORT MTI=2': Parseado correctamente sin errores.")
    else:
        print(f"  [FAIL] Test 'SMS-STATUS-REPORT MTI=2': Falló al parsear ({res_sr}).")
        all_passed = False

    return all_passed


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detector avanzado de canales ocultos en SMS / GSM (PCAP & Hex PDU)")
    parser.add_argument("--file", "-f", help="Ruta al archivo .pcap, .pcapng o .txt con PDUs Hex")
    parser.add_argument("--pdu", "-p", help="Cadena PDU hexadecimal individual")
    parser.add_argument("--smsc", choices=["auto", "yes", "no"], default="auto",
                        help="Modo de prefijo SMSC (auto, yes, no)")
    parser.add_argument("--test", "-t", action="store_true",
                        help="Ejecutar suite de pruebas unitarias internas")
    args = parser.parse_args()

    if args.test:
        sys.exit(0 if run_self_tests() else 1)

    detector = SMSAnomalyDetector(smsc_mode=args.smsc)

    if args.pdu:
        res = detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        if "error" in res:
            print(f"[!] Error al analizar la PDU: {res['error']}")
            sys.exit(1)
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

    elif args.file:
        print(f"[*] Analizando archivo de tráfico: {args.file}...")
        try:
            items = parse_pcap_stream(args.file)
            print(f"[*] Procesando {len(items)} tramas/stream extraídos...")
            analyzed_count = 0
            severe_anomalies_count = 0
            medium_anomalies_count = 0

            for p_id, item in items:
                if isinstance(item, dict):  # Trama SMPP parseada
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

            if severe_anomalies_count > 0 or medium_anomalies_count > 0:
                sys.exit(2)
            sys.exit(0)

        except Exception as e:
            print(f"[!] Error crítico al procesar el archivo: {e}")
            sys.exit(1)
    else:
        sys.exit(0 if run_self_tests() else 1)


if __name__ == "__main__":
    main()