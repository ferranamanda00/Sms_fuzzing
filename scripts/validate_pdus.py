#!/usr/bin/env python3
"""Validate the SMS PDUs and reference encodings in the technical document.

Usage:
    python scripts/validate_pdus.py [--docx PATH]

Checks (stdlib only, no external dependencies):
  * All PDUs in Anexo A have lengths consistent with their AT+CMGS value
    (AT+CMGS counts TPDU bytes, excluding the SMSC prefix).
  * The reference text "mensaje de prueba" packs to the expected GSM 7-bit
    septets/bytes, and its 8-bit and UCS-2 forms are present.
  * The V2 fragments and the SCTS timestamp used in the document decode as
    stated.
"""
from __future__ import annotations

import argparse
import html
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DOCX = ROOT / "SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx"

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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--docx", type=Path, default=DEFAULT_DOCX)
    args = ap.parse_args()

    if not args.docx.exists():
        print(f"ERROR: no existe {args.docx}", file=sys.stderr)
        return 2

    paras = extract_paragraphs(args.docx)
    full_text = "\n".join(paras)
    errors: list[str] = []

    # 1) Reference text encodings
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

    # 2) Annex A PDU lengths vs AT+CMGS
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

    # 3) Timestamp used in SMS-DELIVER examples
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


if __name__ == "__main__":
    raise SystemExit(main())
