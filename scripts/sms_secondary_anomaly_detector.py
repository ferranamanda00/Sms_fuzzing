#!/usr/bin/env python3
"""
Detector de vulnerabilidades SMS/GSM complementarias.

Detecta las alertas acordadas que no cubre ``sms_main_anomaly_detector.py``:
  A1  SMS Silencioso / Tipo 0 (TP-PID=0x40)
  A2  Replace Short Message Type 1-7 (TP-PID=0x41-0x47)
  A3  Device Triggering Short Message (TP-PID=0x48)
  A7  ME Data download (TP-PID=0x7D)
  A8  ME De-personalization Short Message (TP-PID=0x7E)
  C2  UDL declara menos bytes: datos sobrantes tras TP-UD
  C4  STATUS-REPORT con UDL inconsistente o datos sobrantes

Reutiliza de ``sms_main_anomaly_detector.py`` el soporte de capturas PCAP/PCAPNG, GSMTAP,
SMPP, parseo de direcciones, DCS y decodificacion de texto.

Subcomandos:
  detectar  Analiza una captura PCAP/PCAPNG o una PDU hexadecimal.
  autotest  Ejecuta las pruebas internas del detector.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import sms_main_anomaly_detector as base  # noqa: E402

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass


def _add_alert(alerts: List[Dict[str, str]], vector: str,
               risk: str, details: str) -> None:
    alerts.append({"vector": vector, "risk": risk, "details": details})


def _escape_bytes(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02X}" for b in data)


def _is_severe_risk(risk: str) -> bool:
    return "ALTO" in risk or "CRÍTICO" in risk


class SMSVulnerabilityDetector:
    """Detector de las reglas A1-A3, A7-A8, C2 y C4."""

    def __init__(self, smsc_mode: str = "auto"):
        self.smsc_mode = smsc_mode
        self.alerts_found: List[Dict[str, Any]] = []
        self._addr_detector = base.SMSAnomalyDetector(smsc_mode="auto")

    # ------------------------------------------------------------------
    # Helpers de parseo / decodificacion
    # ------------------------------------------------------------------
    @staticmethod
    def _expected_ud_bytes(dcs: int, udl: int) -> int:
        info = base.classify_dcs(dcs)
        if info['compressed']:
            return udl
        if info['codec'] == '7bit':
            return (udl * 7 + 7) // 8
        return udl

    def _parse_address(self, raw: bytes, start_idx: int) -> Tuple[str, int, int]:
        return self._addr_detector.parse_bcd_address(raw, start_idx)

    def _decode_benign(self, codec: str, compressed: bool, user_data: bytes,
                       udl: int, udhi: int,
                       udh_info: Optional[Dict[str, Any]]) -> str:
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
                return base.decode_gsm7_septets(payload, septets, fill_bits)
            return base.decode_gsm7_septets(user_data, max(0, udl), 0)
        if codec == '8bit':
            return payload.decode('latin-1', errors='replace')
        if codec == 'ucs2':
            return base.decode_ucs2(payload)
        return ""

    # ------------------------------------------------------------------
    # Reglas TP-PID: A1, A2, A3, A7, A8
    # ------------------------------------------------------------------
    def _check_pid(self, pid: int, mti: int,
                   packet_id: str) -> List[Dict[str, str]]:
        alerts: List[Dict[str, str]] = []

        if pid == 0x40:
            if mti == 0:
                _add_alert(
                    alerts,
                    "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                    "ALTO (Mensaje Silencioso sin Notificación al Usuario)",
                    f"Mensaje Tipo 0 SMS-DELIVER detectado en {packet_id}. "
                    "El dispositivo confirma la recepción sin mostrar ni "
                    "notificar el mensaje al usuario.")
            elif mti == 1:
                _add_alert(
                    alerts,
                    "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                    "MEDIO (Tipo 0 en SMS-SUBMIT, inusual)",
                    f"TP-PID=0x40 en SMS-SUBMIT ({packet_id}). El "
                    "comportamiento Tipo 0 se define al recibir en el ME; "
                    "su uso en MO es inusual.")
            else:
                _add_alert(
                    alerts,
                    "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                    "MEDIO (Tipo 0 en SMS-STATUS-REPORT, inusual)",
                    f"TP-PID=0x40 en SMS-STATUS-REPORT ({packet_id}).")
        elif 0x41 <= pid <= 0x47:
            n = pid - 0x40
            _add_alert(
                alerts,
                f"A2 · Replace Short Message Type {n} (TP-PID=0x{pid:02X})",
                "MEDIO (Reemplazo Silencioso de Mensaje Anterior)",
                f"Comando de reemplazo de mensaje en memoria detectado "
                f"(TP-PID=0x{pid:02X}) en {packet_id}.")
        elif pid == 0x48:
            _add_alert(
                alerts,
                "A3 · Device Triggering Short Message (TP-PID=0x48)",
                "MEDIO/ALTO (Disparo Remoto de Dispositivo)",
                f"Mensaje de disparo de dispositivo IoT/M2M detectado "
                f"(TP-PID=0x48) en {packet_id}.")
        elif pid == 0x7D:
            _add_alert(
                alerts,
                "A7 · ME Data download (TP-PID=0x7D)",
                "ALTO (Descarga de Datos Directa al Terminal)",
                f"TP-PID=0x7D (ME Data download) detectado en {packet_id}.")
        elif pid == 0x7E:
            _add_alert(
                alerts,
                "A8 · ME De-personalization Short Message (TP-PID=0x7E)",
                "ALTO (Despersonalización del Terminal)",
                f"TP-PID=0x7E (ME De-personalization) detectado en "
                f"{packet_id}.")

        return alerts

    # ------------------------------------------------------------------
    # Analisis de TPDU
    # ------------------------------------------------------------------
    def _analyze_tpdu(self, raw: bytes, start: int, smsc_info: str,
                      packet_id: str
                      ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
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
                recipient, idx, _ = self._parse_address(raw, idx)
            elif mti == 0:
                sender, idx, _ = self._parse_address(raw, idx)
            else:
                if idx >= len(raw):
                    return ({"error": "PDU truncada en MR (SMS-STATUS-REPORT)"}, None)
                mr = raw[idx]
                idx += 1
                mms = srr_sri_flag
                recipient, idx, _ = self._parse_address(raw, idx)
        except ValueError as e:
            return ({"error": f"Error al parsear dirección PDU: {e}"}, None)

        pid = 0
        dcs = 0
        udl = 0
        user_data = b""
        extra_bytes = b""
        exact_length = True
        length_ok = True
        has_udl = False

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
                has_udl = False

            if has_udl:
                expected = self._expected_ud_bytes(dcs, udl)
                actual = len(raw) - idx
                user_data = raw[idx:idx + expected]
                if actual > expected:
                    extra_bytes = raw[idx + expected:]
                if actual != expected:
                    length_ok = False
                exact_length = (actual == expected)
            else:
                if idx < len(raw):
                    extra_bytes = raw[idx:]
                    length_ok = False
                exact_length = (idx == len(raw))

        # Alertas de reglas
        alerts: List[Dict[str, str]] = []
        alerts.extend(self._check_pid(pid, mti, packet_id))

        if mti in (0, 1):
            if extra_bytes:
                expected = self._expected_ud_bytes(dcs, udl)
                _add_alert(
                    alerts,
                    "C2 · Inconsistencia UDL (bytes sobrantes tras TP-UD)",
                    "MEDIO (Datos Ocultos / Padding Anómalo)",
                    f"UDL declara {udl} ({expected} bytes esperados), pero "
                    f"existen bytes sobrantes ({len(extra_bytes)}): "
                    f"0x{extra_bytes.hex()} ('{_escape_bytes(extra_bytes)}').")
        else:
            if has_udl:
                expected = self._expected_ud_bytes(dcs, udl)
                if len(user_data) < expected:
                    _add_alert(
                        alerts,
                        "C4 · STATUS-REPORT con UDL inconsistente (contenido truncado)",
                        "ALTO (PDU Incompleta o Parser Fuzzing / DoS)",
                        f"TP-UDL declara {udl} ({expected} bytes esperados), "
                        f"pero solo existen {len(user_data)} bytes.")
                elif extra_bytes:
                    _add_alert(
                        alerts,
                        "C4 · STATUS-REPORT con UDL inconsistente (bytes sobrantes)",
                        "MEDIO (Datos Ocultos / Padding Anómalo)",
                        f"TP-UDL declara {udl} ({expected} bytes esperados), "
                        f"pero existen {len(user_data) + len(extra_bytes)} "
                        f"bytes; {len(extra_bytes)} sobrantes: "
                        f"0x{extra_bytes.hex()} ('{_escape_bytes(extra_bytes)}').")
            elif extra_bytes:
                _add_alert(
                    alerts,
                    "C4 · Datos sobrantes tras STATUS-REPORT sin TP-UDL",
                    "MEDIO (Datos Ocultos / Padding Anómalo)",
                    f"Existen {len(extra_bytes)} bytes tras los campos "
                    f"obligatorios sin TP-PI que declare TP-UDL: "
                    f"0x{extra_bytes.hex()} ('{_escape_bytes(extra_bytes)}').")

        dcs_cls = base.classify_dcs(dcs)
        udh_info = base.dissect_udh(user_data) if udhi == 1 else {
            'present': False, 'valid': True, 'udhl': 0, 'ies': [],
            'payload_after': b'', 'anomalies': []
        }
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
            "pid_int": pid,
            "dcs": f"0x{dcs:02X}",
            "dcs_codec": dcs_cls['codec'],
            "udl": udl,
            "user_data_hex": user_data.hex(),
            "user_data": user_data,
            "udh": udh_info,
            "benign_text": benign_text,
            "extra_bytes": extra_bytes,
            "extra_hex": extra_bytes.hex(),
            "extra_ascii": _escape_bytes(extra_bytes) if extra_bytes else "",
            "anomalies": alerts,
            "_exact_length": exact_length,
            "_length_ok": length_ok,
        }
        return (result, {})

    # ------------------------------------------------------------------
    # Analisis de PDU / SMPP / capturas
    # ------------------------------------------------------------------
    def analyze_pdu_bytes(self, raw: bytes, packet_id: str = "PDU") -> Dict[str, Any]:
        if len(raw) < 3:
            return {"error": "PDU demasiado corta (menos de 3 bytes)"}

        candidates: List[Tuple[int, str, bool]] = []
        prefix = base.parse_smsc_prefix(raw, 0)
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
        _score, result, _state = successes[0]
        result.pop("_exact_length", None)
        result.pop("_length_ok", None)
        self.alerts_found.extend(result.get("anomalies", []))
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

    def analyze_smpp_message(self, parsed: Dict[str, Any],
                             packet_id: str = "SMPP") -> Dict[str, Any]:
        msg_type = parsed.get("type", "SMS-SUBMIT")
        mti = 1 if msg_type == "SMS-SUBMIT" else 0
        sender = parsed.get("sender", "") or ""
        recipient = parsed.get("recipient", "") or ""
        dcs = int(parsed.get("dcs", 0))
        pid = int(parsed.get("pid", 0))
        udhi = int(parsed.get("udhi", 0))
        srr = parsed.get("srr")
        short_message = parsed.get("short_message", b"") or b""

        alerts = self._check_pid(pid, mti, packet_id)
        dcs_cls = base.classify_dcs(dcs)
        udl = len(short_message)
        udh_info = base.dissect_udh(short_message) if udhi == 1 else {
            'present': False, 'valid': True, 'udhl': 0, 'ies': [],
            'payload_after': b'', 'anomalies': []
        }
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
            "pid_int": pid,
            "dcs": f"0x{dcs:02X}",
            "dcs_codec": dcs_cls['codec'],
            "udl": udl,
            "user_data_hex": short_message.hex(),
            "user_data": short_message,
            "udh": udh_info,
            "benign_text": benign_text,
            "extra_bytes": b"",
            "extra_hex": "",
            "extra_ascii": "",
            "anomalies": alerts,
        }
        self.alerts_found.extend(alerts)
        return result

    def analyze_file(self, path: str) -> List[Tuple[str, Dict[str, Any]]]:
        items = base.parse_pcap_stream(str(path))
        results: List[Tuple[str, Dict[str, Any]]] = []
        for name, item in items:
            if isinstance(item, dict):
                res = self.analyze_smpp_message(item, name)
            else:
                res = self.analyze_pdu_bytes(item, name)
            results.append((name, res))
        return results


# ----------------------------------------------------------------------
# Pruebas internas
# ----------------------------------------------------------------------
_SCTS_HEX = "62215121436580"
_DT_HEX = "62215121446580"


def _test_encode_addr(digits: str) -> bytes:
    body = digits.lstrip("+")
    out = bytearray()
    for i in range(0, len(body), 2):
        lo = int(body[i])
        hi = int(body[i + 1]) if i + 1 < len(body) else 0xF
        out.append((hi << 4) | lo)
    return bytes([len(body), 0x91]) + bytes(out)


def _test_deliver(pid: int, dcs: int = 0x00, ud: bytes = b"",
                  udl: Optional[int] = None, extra: bytes = b"") -> bytes:
    if udl is None:
        udl = len(ud)
    return (b"\x00\x00" + _test_encode_addr("34600123456") +
            bytes([pid, dcs]) + bytes.fromhex(_SCTS_HEX) +
            bytes([udl]) + ud + extra)


def _test_submit(pid: int, dcs: int = 0x00, ud: bytes = b"",
                 udl: Optional[int] = None, extra: bytes = b"") -> bytes:
    if udl is None:
        udl = len(ud)
    return (b"\x00\x01\x00" + _test_encode_addr("34600123456") +
            bytes([pid, dcs]) + bytes([udl]) + ud + extra)


def _test_status_report(pi: int = 0x00, optional: bytes = b"",
                        extra: bytes = b"") -> bytes:
    return (b"\x00\x02\x00" + _test_encode_addr("34600123456") +
            bytes.fromhex(_SCTS_HEX) + bytes.fromhex(_DT_HEX) +
            b"\x00" + bytes([pi]) + optional + extra)


def run_self_tests() -> bool:
    print("[*] Ejecutando suite de pruebas de detección de vulnerabilidades SMS...")
    test_cases = [
        ("A1 SMS Silencioso DELIVER", _test_deliver(pid=0x40), "A1 · SMS Silencioso / Tipo 0", "ALTO"),
        ("A2 Replace Short Message Type 5",
         _test_deliver(pid=0x45), "A2 · Replace Short Message Type 5", "MEDIO"),
        ("A3 Device Triggering", _test_deliver(pid=0x48), "A3 · Device Triggering Short Message", "ALTO"),
        ("A7 ME Data download", _test_deliver(pid=0x7D), "A7 · ME Data download", "ALTO"),
        ("A8 ME De-personalization", _test_deliver(pid=0x7E), "A8 · ME De-personalization Short Message", "ALTO"),
        ("C2 UDL con bytes sobrantes",
         _test_deliver(pid=0x00, dcs=0x04, ud=b"OK", udl=2, extra=bytes.fromhex("DEADBEEF")),
         "C2 · Inconsistencia UDL", "MEDIO"),
        ("C4 STATUS-REPORT truncado",
         _test_status_report(pi=0x04, optional=bytes([5]) + b"AB"),
         "C4 · STATUS-REPORT con UDL inconsistente", "ALTO"),
    ]

    all_passed = True
    for name, pdu, expected_vector, expected_risk in test_cases:
        detector = SMSVulnerabilityDetector()
        res = detector.analyze_pdu_bytes(pdu, name)
        if "error" in res:
            print(f"  [FAIL] Test '{name}': error de parseo ({res['error']}).")
            all_passed = False
            continue
        found = any(expected_vector in a["vector"] and expected_risk in a["risk"]
                    for a in res.get("anomalies", []))
        if found:
            print(f"  [OK] Test '{name}': Detectado correctamente.")
        else:
            print(f"  [FAIL] Test '{name}': No se detectó '{expected_vector}' "
                  f"con riesgo '{expected_risk}' ({res.get('anomalies')}).")
            all_passed = False
    return all_passed


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------
def _print_result(packet_id: str, res: Dict[str, Any]) -> None:
    print("-" * 75)
    print(f"PACKET / PDU : {packet_id} [{res.get('type', 'DESCONOCIDO')}]")
    print(f"EMISOR       : {res.get('sender') or 'N/A'}")
    print(f"DESTINATARIO : {res.get('recipient') or 'N/A'}")
    print(f"SMSC         : {res.get('smsc', 'N/A')} | TP-PID: {res.get('pid', '0x00')} "
          f"| TP-DCS: {res.get('dcs', '0x00')} | UDL: {res.get('udl', 0)}")
    if res.get("benign_text"):
        print(f"TEXTO VISIBLE: \"{res['benign_text']}\"")
    if res.get("extra_bytes"):
        print(f"PAYLOAD SOBRANTE: 0x{res['extra_hex']} ('{res['extra_ascii']}')")
    alerts = res.get("anomalies", [])
    if not alerts:
        print("[+] Sin alertas para esta PDU.")
    else:
        for a in alerts:
            print(f"[!] {a['vector']} [{a['risk']}]: {a['details']}")
    print("-" * 75)


def _cli_detectar(args: argparse.Namespace) -> int:
    if not args.pdu and not args.file:
        print("[!] Debes indicar --file o --pdu.", file=sys.stderr)
        return 1

    detector = SMSVulnerabilityDetector(smsc_mode=args.smsc)

    if args.pdu:
        res = detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        if "error" in res:
            print(f"[!] Error al analizar la PDU: {res['error']}")
            return 1
        _print_result("PDU-CLI", res)
        return 2 if res.get("anomalies") else 0

    print(f"[*] Analizando archivo de tráfico: {args.file}...")
    try:
        results = detector.analyze_file(args.file)
    except Exception as e:
        print(f"[!] Error crítico al procesar el archivo: {e}")
        return 1

    print(f"[*] Procesando {len(results)} tramas/stream extraídos...")
    analyzed_count = 0
    total_alerts = 0
    severe_alerts = 0
    medium_alerts = 0

    for p_name, res in results:
        if "error" in res:
            print(f"[-] {p_name}: Error de parseo - {res['error']}")
            continue
        analyzed_count += 1
        alerts = res.get("anomalies", [])
        if not alerts:
            continue
        print(f"\n[!] {p_name} -> {res.get('type')} "
              f"(PID:{res.get('pid')} DCS:{res.get('dcs')} UDL:{res.get('udl')}):")
        if res.get("extra_bytes"):
            print(f"    PAYLOAD SOBRANTE: 0x{res['extra_hex']} ('{res['extra_ascii']}')")
        for a in alerts:
            total_alerts += 1
            if _is_severe_risk(a["risk"]):
                severe_alerts += 1
            else:
                medium_alerts += 1
            print(f"    - {a['vector']} [{a['risk']}]: {a['details']}")

    print("\n=== RESUMEN DE ANÁLISIS ===")
    print(f"PDUs analizadas con éxito: {analyzed_count}")
    print(f"Alertas totales registradas: {total_alerts}")
    print(f"Alertas de riesgo MEDIO: {medium_alerts}")
    print(f"Alertas de riesgo ALTO/CRÍTICO: {severe_alerts}")
    return 2 if total_alerts > 0 else 0


def _cli_autotest(_args: argparse.Namespace) -> int:
    return 0 if run_self_tests() else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sms_secondary_anomaly_detector.py",
        description=("Detector de vulnerabilidades SMS/GSM complementarias: "
                     "SMS silencioso, TP-PID especiales y anomalías de longitud "
                     "(A1, A2, A3, A7, A8, C2, C4)."),
        epilog=(
            "Ejemplos:\n"
            "  python scripts/sms_secondary_anomaly_detector.py detectar --file capturas/captura_anomalias_sms.pcap\n"
            "  python scripts/sms_secondary_anomaly_detector.py detectar --pdu \"00...\"\n"
            "  python scripts/sms_secondary_anomaly_detector.py autotest"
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

    p_test = sub.add_parser("autotest", help="ejecutar las pruebas internas del detector")
    p_test.set_defaults(handler=_cli_autotest)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())