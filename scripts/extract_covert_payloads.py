#!/usr/bin/env python3
"""
Extractor Forense de Cargas Ocultas en SMS (Covert Payload Extractor)
Analiza capturas PCAP/PDU y extrae automáticamente los datos secretos
incrustados mediante canales encubiertos GSM/SMS (V1-V6, iMelody, SMS Tipo 0).
"""

import sys
import struct
import re
import argparse
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional

# Forzar salida segura UTF-8 en consola
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass


def decode_gsm7_septets(data: bytes, num_septets: int, bit_offset: int = 0) -> str:
    """Decodifica septetos de 7 bits empaquetados en octetos GSM."""
    gsm_alphabet = (
        "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
        "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
    )
    result = []
    bit_buf = 0
    bits_in_buf = 0
    
    # Pre-cargar bit_offset si existe
    for byte in data:
        bit_buf |= (byte << bits_in_buf)
        bits_in_buf += 8
        while bits_in_buf >= 7 and len(result) < num_septets:
            septet = bit_buf & 0x7F
            bit_buf >>= 7
            bits_in_buf -= 7
            if septet < len(gsm_alphabet):
                result.append(gsm_alphabet[septet])
            else:
                result.append('?')
    return "".join(result)


def parse_bcd_address(raw: bytes, start_idx: int) -> Tuple[str, int]:
    """Parsea una dirección BCD (OA/DA) en formato PDU."""
    if start_idx >= len(raw):
        return "", start_idx
    digit_count = raw[start_idx]
    start_idx += 1
    if digit_count == 0:
        return "", start_idx
    
    toa = raw[start_idx]
    start_idx += 1
    num_bytes = (digit_count + 1) // 2
    address_bytes = raw[start_idx : start_idx + num_bytes]
    start_idx += num_bytes
    
    digits = []
    if (toa & 0x70) == 0x10: # International number
        digits.append("+")
    for b in address_bytes:
        low = b & 0x0F
        high = (b >> 4) & 0x0F
        if low <= 9:
            digits.append(str(low))
        if high <= 9:
            digits.append(str(high))
    return "".join(digits), start_idx


class CovertPayloadExtractor:
    def __init__(self):
        pass

    def extract_from_pdu(self, raw_pdu: bytes, packet_name: str = "PDU") -> Dict[str, Any]:
        """Extrae la información oculta y metadatos de una trama PDU."""
        idx = 0
        smsc_len = raw_pdu[idx]
        idx += 1
        if smsc_len > 0:
            idx += smsc_len # Saltar SMSC address
            
        if idx >= len(raw_pdu):
            return {"error": "PDU truncada"}
            
        first_octet = raw_pdu[idx]
        idx += 1
        
        mti = first_octet & 0x03
        udhi = (first_octet >> 6) & 0x01
        srr_sri = (first_octet >> 5) & 0x01
        vpf = (first_octet >> 3) & 0x03
        
        msg_type = "SMS-SUBMIT" if mti == 1 else ("SMS-DELIVER" if mti == 0 else "SMS-STATUS-REPORT")
        
        mr = 0
        if mti in (1, 2):
            mr = raw_pdu[idx]
            idx += 1
            
        address, idx = parse_bcd_address(raw_pdu, idx)
        
        if idx + 2 > len(raw_pdu):
            return {"error": "PDU truncada en PID/DCS"}
            
        pid = raw_pdu[idx]
        dcs = raw_pdu[idx + 1]
        idx += 2
        
        # Saltar Timestamps / Validity Periods
        if mti == 0:
            idx += 7
        elif mti == 1:
            if vpf == 2:
                idx += 1
            elif vpf in (1, 3):
                idx += 7
        elif mti == 2:
            idx += 15
            
        if idx >= len(raw_pdu):
            return {"error": "PDU truncada antes de UDL"}
            
        udl = raw_pdu[idx]
        idx += 1
        
        user_data = raw_pdu[idx:]
        
        extracted_info = {
            "packet": packet_name,
            "type": msg_type,
            "address": address,
            "pid": f"0x{pid:02X}",
            "dcs": f"0x{dcs:02X}",
            "udl": udl,
            "vector": "Sin anomalía detectada",
            "covert_payload_hex": "",
            "covert_payload_ascii": "",
            "mechanism": "",
            "benign_text": ""
        }
        
        # Caso: SMS Silencioso / Tipo 0
        if pid == 0x40:
            extracted_info["vector"] = "SMS Silencioso / Tipo 0 (Geolocalización/Sondeo)"
            extracted_info["covert_payload_hex"] = "N/A (Trama de señalización sin payload visible)"
            extracted_info["covert_payload_ascii"] = "[Ping de red silencioso]"
            extracted_info["mechanism"] = "TP-PID=0x40 fuerza al módem a responder en SDCCH sin mostrar mensaje ni sonar en pantalla."
            extracted_info["benign_text"] = "(Mensaje Vacío / Silencioso)"
            return extracted_info

        # Caso: Análisis de UDH y Carga Útil
        if udhi == 1 and len(user_data) > 0:
            udhl = user_data[0]
            if len(user_data) >= 1 + udhl:
                udh_bytes = user_data[1 : 1 + udhl]
                payload_after_udh = user_data[1 + udhl :]
                
                # Parsear IEs en UDH
                u_idx = 0
                while u_idx < len(udh_bytes):
                    if u_idx + 2 > len(udh_bytes):
                        break
                    iei = udh_bytes[u_idx]
                    iedl = udh_bytes[u_idx + 1]
                    ied = udh_bytes[u_idx + 2 : u_idx + 2 + iedl]
                    u_idx += 2 + iedl
                    
                    # V1: Single Text SMS (IEI 0x08 u 0x00 con total=1, seq=1)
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
                            
                        ref_hex = ref_bytes.hex().upper()
                        
                        if total == 1 and seq == 1:
                            extracted_info["vector"] = "V1 · Single Text SMS (Abuso de UDH en SMS Único)"
                            extracted_info["covert_payload_hex"] = ref_hex
                            # Decodificar ASCII si es imprimible
                            ascii_str = "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02X}" for b in ref_bytes)
                            extracted_info["covert_payload_ascii"] = ascii_str
                            extracted_info["mechanism"] = f"Incrustados {len(ref_bytes)} bytes secretos en el campo Reference Number del UDH (total=1, seq=1)."
                            
                        elif total > 1:
                            is_ascii = len(ref_bytes) > 0 and all(32 <= b <= 126 for b in ref_bytes)
                            if is_ascii:
                                ascii_val = ref_bytes.decode('ascii', errors='ignore')
                                extracted_info["vector"] = f"V2 · CSMS Reference Number (Texto ASCII en CSMS {seq}/{total})"
                                extracted_info["covert_payload_hex"] = ref_hex
                                extracted_info["covert_payload_ascii"] = ascii_val
                                extracted_info["mechanism"] = f"Incrustada cadena ASCII '{ascii_val}' en el número de referencia del fragmento {seq}/{total} del CSMS."

                    # V3: Picture SMS Originator Port (IEI 0x05, Destino 0x158A)
                    if iei == 0x05 and len(ied) >= 4:
                        dst_port = (ied[0] << 8) | ied[1]
                        src_port = (ied[2] << 8) | ied[3]
                        if dst_port == 0x158A and src_port != 0x0000:
                            extracted_info["vector"] = "V3 · Picture SMS Originator Port (Puerto Origen Oculto)"
                            extracted_info["covert_payload_hex"] = f"{src_port:04X}"
                            src_bytes = bytes([ied[2], ied[3]])
                            ascii_str = "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02X}" for b in src_bytes)
                            extracted_info["covert_payload_ascii"] = ascii_str
                            extracted_info["mechanism"] = f"Incrustados 2 bytes secretos (Puerto Origen 0x{src_port:04X}) en SMS gráfico OTA dirigido al puerto 0x158A."

                # V4: Melodious Sound / iMelody Padding (Buscar END:IMELODY)
                footer_pos = payload_after_udh.find(b"END:IMELODY")
                if footer_pos != -1:
                    end_pos = footer_pos + len(b"END:IMELODY")
                    trailing_bytes = payload_after_udh[end_pos:]
                    if len(trailing_bytes) > 0:
                        extracted_info["vector"] = "V4 · Melodious Sound (Padding tras END:IMELODY)"
                        extracted_info["covert_payload_hex"] = trailing_bytes.hex().upper()
                        ascii_str = "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02X}" for b in trailing_bytes)
                        extracted_info["covert_payload_ascii"] = ascii_str
                        extracted_info["mechanism"] = f"Incrustados {len(trailing_bytes)} bytes de datos ocultos tras el pie de página iMelody 'END:IMELODY'."

                # Extraer texto benigno de cobertura
                if dcs in (0x00, 0x08): # 7-bit
                    # Calcular alineación de septetos post-UDH
                    udh_bits = (1 + udhl) * 8
                    fill_bits = (7 - (udh_bits % 7)) % 7
                    num_septets = (udl * 7 - udh_bits - fill_bits) // 7
                    if num_septets > 0:
                        try:
                            extracted_info["benign_text"] = decode_gsm7_septets(payload_after_udh, num_septets, fill_bits)
                        except Exception:
                            extracted_info["benign_text"] = payload_after_udh.decode('ascii', errors='ignore')
                elif dcs == 0x04: # 8-bit
                    extracted_info["benign_text"] = payload_after_udh.decode('ascii', errors='ignore')

        return extracted_info


def parse_pcap_packets(filepath: str) -> List[Tuple[str, bytes]]:
    """Extrae PDUs de un archivo PCAP/PCAPNG."""
    packets = []
    with open(filepath, 'rb') as f:
        data = f.read()

    if len(data) < 24:
        return packets

    magic = data[0:4]
    if magic in (b'\xa1\xb2\xc3\xd4', b'\xd4\xc3\xb2\xa1'):
        endian = '>' if magic == b'\xa1\xb2\xc3\xd4' else '<'
        offset = 24
        pkt_cnt = 0
        while offset + 16 <= len(data):
            hdr = data[offset : offset + 16]
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + 'IIII', hdr)
            offset += 16
            pkt_data = data[offset : offset + incl_len]
            offset += incl_len
            pkt_cnt += 1
            
            # Buscar payload PDU dentro de GSMTAP / IP / UDP
            if len(pkt_data) >= 58 and pkt_data[12:14] == b'\x08\x00' and pkt_data[23] == 17: # IP / UDP
                # GSMTAP header at offset 42 (14 eth + 20 ip + 8 udp)
                pdu_bytes = pkt_data[58:]
                packets.append((f"Paquete #{pkt_cnt}", pdu_bytes))
            else:
                packets.append((f"Paquete #{pkt_cnt}", pkt_data))
    return packets


def main():
    parser = argparse.ArgumentParser(description="Extractor Forense de Cargas Ocultas en SMS (PCAP/PDU)")
    default_pcap = Path(__file__).resolve().parents[1] / "capturas" / "captura_anomalias_sms.pcap"
    parser.add_argument("--file", "-f", default=str(default_pcap), help="Ruta al archivo PCAP")
    args = parser.parse_args()

    extractor = CovertPayloadExtractor()
    pkts = parse_pcap_packets(args.file)

    print("=" * 75)
    print("      EXTRACTOR FORENSE DE CARGAS OCULTAS EN SMS / GSM (PCAP PDU)")
    print("=" * 75)
    print(f"[*] Archivo analizado: {args.file}")
    print(f"[*] Total de paquetes extraídos: {len(pkts)}\n")

    for p_name, p_bytes in pkts:
        res = extractor.extract_from_pdu(p_bytes, p_name)
        if "error" in res:
            print(f"[-] {p_name}: Error - {res['error']}")
            continue
            
        print("-" * 75)
        print(f"PACKET / PDU : {res['packet']} [{res['type']}] -> Destino/Origen: {res['address']}")
        print(f"VECTOR CANAL  : {res['vector']}")
        print(f"MECANISMO     : {res['mechanism']}")
        print(f"PAYLOAD HEX   : 0x{res['covert_payload_hex']}")
        print(f"PAYLOAD ASCII : '{res['covert_payload_ascii']}'")
        if res['benign_text']:
            print(f"TEXTO VISIBLE : \"{res['benign_text']}\"")
        print("-" * 75 + "\n")

if __name__ == "__main__":
    main()
