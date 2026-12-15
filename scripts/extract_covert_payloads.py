#!/usr/bin/env python3
"""
Extractor forense de cargas ocultas en SMS (Covert Payload Extractor).

Reutiliza el parser y la disección de PDUs del detector para analizar capturas
PCAP/PCAPNG (clásico, nanosegundos, little/big-endian, GSMTAP UDP/4729 y SMPP)
y extraer los datos secretos incrustados en canales encubiertos GSM/SMS:
V1, V2, V3, V4 (iMelody en IEI 0x0C o tras UDH), V5, V6 y TP-PID.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from detect_sms_covert_channels import (  # noqa: E402
    SMSAnomalyDetector,
    classify_dcs,
    decode_gsm7_septets,
    decode_ucs2,
    dissect_udh,
    parse_pcap_stream,
)

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass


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

        # Prioridad para el vector principal: V4 > V3 > V2 > V1 > PID > otros.
        by_vector = anomalies

        def find_anomaly(prefix: str, contains: Optional[str] = None) -> Optional[Dict[str, str]]:
            for a in by_vector:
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
        v3 = find_anomaly("V3")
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
        elif v3:
            src_bytes = b""
            for ie in ies:
                if ie["iei"] == 0x05 and ie["iedl"] == 4:
                    dst_port = (ie["ied"][0] << 8) | ie["ied"][1]
                    if dst_port == 0x158A:
                        src_bytes = ie["ied"][2:4]
                        break
            info["vector"] = v3["vector"]
            info["covert_payload_hex"] = src_bytes.hex().upper()
            info["covert_payload_ascii"] = _escape_bytes(src_bytes)
            info["mechanism"] = (
                "Incrustados 2 bytes secretos en el puerto de origen "
                f"({info['covert_payload_hex']}) de un Picture SMS OTA dirigido al puerto 0x158A."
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
        elif anomalies:
            primary = next(
                (a for a in anomalies
                 if any(k in a.get("vector", "") for k in ("TP-PID", "Tipo 0", "(U)SIM", "ME Data", "ME De-personalization"))),
                anomalies[0])
            info["vector"] = primary.get("vector", "Anomalía detectada")
            info["mechanism"] = "; ".join(a.get("details", "") for a in anomalies)
            # Tipo 0 canónico MT: sin TP-UD; se conserva una descripción legible.
            if res.get("pid") == "0x40" and str(res.get("type", "")).startswith("SMS-DELIVER"):
                info["covert_payload_ascii"] = "[Ping de red silencioso]"
                info["mechanism"] = (
                    "TP-PID=0x40 (SMS Tipo 0) en SMS-DELIVER: el terminal acusa recibo "
                    "sin mostrar mensaje ni requerir memoria."
                )
                if not info["benign_text"]:
                    info["benign_text"] = "(Mensaje Vacío / Silencioso)"

        # Si el texto visible es una cadena vacía en Tipo 0 MT, marcarlo.
        if res.get("pid") == "0x40" and str(res.get("type", "")).startswith("SMS-DELIVER"):
            if not info["benign_text"]:
                info["benign_text"] = "(Mensaje Vacío / Silencioso)"

        return info


def _fmt_hex(value: str) -> str:
    if not value:
        return "N/A"
    value = value.strip()
    if value.upper().startswith("N/A"):
        return "N/A"
    return value if value.lower().startswith("0x") else f"0x{value}"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extractor forense de cargas ocultas en SMS (PCAP/PDU)")
    default_pcap = Path(__file__).resolve().parents[1] / "capturas" / "captura_anomalias_sms.pcap"
    parser.add_argument("--file", "-f", default=str(default_pcap),
                        help="Ruta al archivo PCAP/PCAPNG")
    parser.add_argument("--pdu", "-p", help="PDU hexadecimal individual (opcional)")
    parser.add_argument("--smsc", choices=["auto", "yes", "no"], default="auto",
                        help="Modo de prefijo SMSC para --pdu (auto, yes, no)")
    args = parser.parse_args()

    extractor = CovertPayloadExtractor(smsc_mode=args.smsc)

    if args.pdu:
        print("=" * 75)
        print("      EXTRACTOR FORENSE DE CARGAS OCULTAS EN SMS / GSM (PDU)")
        print("=" * 75)
        res = extractor.detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        info = extractor.build_info(res, "PDU-CLI")
        if "error" in info:
            print(f"[-] PDU-CLI: Error - {info['error']}")
            sys.exit(1)
        items = [("PDU-CLI", info)]
    else:
        pkts = parse_pcap_stream(args.file)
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

    # Correlaciones con estado (V5/V6/V2 entre paquetes)
    corr = extractor.detector.finalize_correlation()
    if corr:
        print("=" * 75)
        print("      ANOMALÍAS POR CORRELACIÓN DE FLUJO (V5 / V6 / V2)")
        print("=" * 75)
        for ca in corr:
            print(f"- {ca['pdu_id']} -> {ca['vector']}")
            print(f"  Riesgo : {ca['risk']}")
            print(f"  Detalle: {ca['details']}\n")


if __name__ == "__main__":
    main()