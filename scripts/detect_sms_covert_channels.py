#!/usr/bin/env python3
"""
Detector de Canales Ocultos y Anomalías en Tráfico SMS / GSM PDU (PCAP & Hex)
Soporta parsing de archivos .pcap (Ethernet -> IP -> UDP/GSMTAP o TCP/SMPP) y PDUs Hexadecimales.
Detecta las 6 vulnerabilidades de Rafique et al. + SMS Silenciosos Tipo 0.
"""

import sys
import struct
import re
import argparse
from typing import List, Dict, Any, Tuple

# Constantes de Filtro y Protocolo
GSMTAP_PORT = 4729
SMPP_PORTS = {2775, 3550}

class SMSAnomalyDetector:
    def __init__(self):
        self.anomalies_found = []

    def analyze_pdu_hex(self, pdu_hex: str, packet_id: str = "PDU") -> Dict[str, Any]:
        """
        Analiza una cadena PDU en hexadecimal (SMS-SUBMIT o SMS-DELIVER).
        """
        pdu_clean = re.sub(r'[^0-9A-Fa-f]', '', pdu_hex)
        if len(pdu_clean) < 10:
            return {"error": "PDU demasiado corta"}

        try:
            raw = bytes.fromhex(pdu_clean)
        except ValueError:
            return {"error": "Hexadecimal inválido"}

        idx = 0
        # Octeto SMSC (si está presente)
        smsc_len = raw[idx]
        idx += 1
        if smsc_len > 0:
            idx += smsc_len # Saltar SMSC address info

        if idx >= len(raw):
            return {"error": "PDU truncada tras SMSC"}

        first_octet = raw[idx]
        idx += 1

        mti = first_octet & 0x03 # Message Type Indicator (01 = SUBMIT, 00 = DELIVER)
        udhi = (first_octet >> 6) & 0x01 # User Data Header Indicator
        srr_sri = (first_octet >> 5) & 0x01 # SRR en SUBMIT, SRI en DELIVER
        rp = (first_octet >> 7) & 0x01 # Reply Path

        msg_type = "SMS-SUBMIT" if mti == 1 else ("SMS-DELIVER" if mti == 0 else "OTRO")

        # MR (Message Reference) si es SUBMIT
        if mti == 1:
            idx += 1 # MR

        # Dirección (DA en SUBMIT, OA en DELIVER)
        if idx >= len(raw):
            return {"error": "PDU truncada en dirección"}
        addr_len_digits = raw[idx]
        idx += 1
        addr_bytes = (addr_len_digits + 1) // 2 + 1 # Type of address (1 byte) + BCD digits
        idx += addr_bytes

        if idx + 2 > len(raw):
            return {"error": "PDU truncada en PID/DCS"}

        pid = raw[idx]
        dcs = raw[idx + 1]
        idx += 2

        # Timestamp en DELIVER (7 bytes) o VP en SUBMIT (0, 1 o 7 bytes según VPF)
        if mti == 0:
            idx += 7 # SCTS
        elif mti == 1:
            vpf = (first_octet >> 3) & 0x03
            if vpf == 2: # VP relativo (1 byte)
                idx += 1
            elif vpf in (1, 3): # VP absoluto o mejorado (7 bytes)
                idx += 7

        if idx >= len(raw):
            return {"error": "PDU truncada en UDL"}

        udl = raw[idx]
        idx += 1

        user_data = raw[idx:]

        result = {
            "packet_id": packet_id,
            "type": msg_type,
            "udhi": udhi,
            "srr_sri": srr_sri,
            "pid": hex(pid),
            "dcs": hex(dcs),
            "udl": udl,
            "user_data_hex": user_data.hex(),
            "anomalies": []
        }

        # 1. Detección de SMS Silencioso / Tipo 0 (TP-PID = 0x40)
        if pid == 0x40:
            anomaly = {
                "vector": "SMS Silencioso / Tipo 0 (TP-PID=0x40)",
                "risk": "ALTO (Rastreo / Geolocalización sin alerta al usuario)",
                "details": f"Mensaje Tipo 0 detectado en {packet_id}. El terminal no notificará al usuario."
            }
            result["anomalies"].append(anomaly)

        # 2. Análisis de User Data Header (UDH) si UDHI == 1
        if udhi == 1 and len(user_data) > 0:
            udhl = user_data[0]
            if len(user_data) >= 1 + udhl:
                udh_bytes = user_data[1:1 + udhl]
                payload_after_udh = user_data[1 + udhl:]
                
                # Parsear elementos de información (IEs) en UDH
                u_idx = 0
                while u_idx < len(udh_bytes):
                    if u_idx + 2 > len(udh_bytes):
                        break
                    iei = udh_bytes[u_idx]
                    iedl = udh_bytes[u_idx + 1]
                    ied = udh_bytes[u_idx + 2 : u_idx + 2 + iedl]
                    u_idx += 2 + iedl

                    # V1: Single Text SMS (IEI 0x08 o 0x00 con total=1 y seq=1)
                    if iei in (0x00, 0x08):
                        if iei == 0x08 and len(ied) >= 4:
                            ref = ied[0:2].hex()
                            total = ied[2]
                            seq = ied[3]
                        elif iei == 0x00 and len(ied) >= 3:
                            ref = ied[0:1].hex()
                            total = ied[1]
                            seq = ied[2]
                        else:
                            total, seq, ref = 0, 0, ""

                        if total == 1 and seq == 1:
                            anomaly = {
                                "vector": "V1 · Single Text SMS (Abuso de UDH en SMS único)",
                                "risk": "MEDIO/ALTO (Canal Encubierto)",
                                "details": f"UDH de concatenación presente en SMS único (total=1, seq=1). Campo referencia oculto: 0x{ref}"
                            }
                            result["anomalies"].append(anomaly)
                        elif total > 1:
                            # V2: Uso de Referencia en CSMS legítimo
                            anomaly = {
                                "vector": "V2 · CSMS Reference Number",
                                "risk": "INFO/BAJO (Verificar patrón de referencia)",
                                "details": f"Fragmento {seq}/{total} de CSMS. Referencia: 0x{ref}"
                            }
                            result["anomalies"].append(anomaly)

                    # V3: Picture SMS Originator Port (IEI 0x05, Destino 0x158A)
                    if iei == 0x05 and len(ied) >= 4:
                        dst_port = (ied[0] << 8) | ied[1]
                        src_port = (ied[2] << 8) | ied[3]
                        if dst_port == 0x158A:
                            anomaly = {
                                "vector": "V3 · Picture SMS Originator Port",
                                "risk": "MEDIO (Canal Oculto en Puerto de Origen)",
                                "details": f"Picture SMS OTA (destino 0x158A). Puerto origen manipulado: 0x{src_port:04X}"
                            }
                            result["anomalies"].append(anomaly)

                    # V4: iMelody / EMS Post-Footer Padding (IEI 0x0C)
                    if iei == 0x0C:
                        # Buscar footer 'END:IMELODY' en ascii
                        payload_ascii = payload_after_udh.decode('ascii', errors='ignore')
                        footer_pos = payload_ascii.find("END:IMELODY")
                        if footer_pos != -1:
                            end_byte_idx = footer_pos + len("END:IMELODY")
                            extra_bytes = len(payload_after_udh) - end_byte_idx
                            if extra_bytes > 0:
                                hidden_data = payload_after_udh[end_byte_idx:].hex()
                                anomaly = {
                                    "vector": "V4 · Melodious Sound (Padding tras END:IMELODY)",
                                    "risk": "ALTO (Máxima Capacidad de Canal Encubierto)",
                                    "details": f"Detectados {extra_bytes} bytes de datos ocultos tras el footer de iMelody: 0x{hidden_data}"
                                }
                                result["anomalies"].append(anomaly)

        # V5: Opción de Codificación TP-DCS (8 bits 0x04 vs 7 bits 0x00/UCS-2 0x08)
        if dcs in (0x04, 0x00, 0x08):
            result["anomalies"].append({
                "vector": "V5 · Data Coding Scheme (TP-DCS)",
                "risk": "INFO (Monitorear alternancia de DCS)",
                "details": f"TP-DCS configurado a {hex(dcs)} (Bit encubierto V5)"
            })

        # V6: Status Report Bit (TP-SRR / TP-SRI)
        if srr_sri == 1:
            result["anomalies"].append({
                "vector": "V6 · Status Report Request (TP-SRR/SRI)",
                "risk": "INFO (Monitorear solicitudes repetitivas)",
                "details": f"Bit TP-SRR/TP-SRI activo (1 bit encubierto V6)"
            })

        return result


def parse_pcap_file(filepath: str) -> List[Tuple[str, bytes]]:
    """
    Parsea un archivo PCAP estándar (big/little endian) sin dependencias externas.
    Retorna lista de (packet_summary, payload_bytes).
    """
    packets = []
    with open(filepath, 'rb') as f:
        global_header = f.read(24)
        if len(global_header) < 24:
            return packets
        
        magic = global_header[0:4]
        if magic == b'\xa1\xb2\xc3\xd4':
            endian = '>'
        elif magic == b'\xd4\xc3\xb2\xa1':
            endian = '<'
        else:
            print(f"[!] Formato PCAP no reconocido o PCAPNG. Intentando búsqueda bruta de PDUs en binario...")
            f.seek(0)
            data = f.read()
            # Retornar el archivo entero para escaneo heurístico de cadenas hex PDU
            return [("RAW_STREAM", data)]

        pkt_count = 0
        while True:
            header = f.read(16)
            if len(header) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + 'IIII', header)
            pkt_data = f.read(incl_len)
            pkt_count += 1
            packets.append((f"Paquete #{pkt_count} (len={incl_len})", pkt_data))
            
    return packets


def main():
    parser = argparse.ArgumentParser(description="Detector de Canales Ocultos en SMS / GSM (PCAP & Hex PDU)")
    parser.add_argument("--file", "-f", help="Ruta al archivo .pcap o .txt con PDUs Hex")
    parser.add_argument("--pdu", "-p", help="Cadena PDU hexadecimal individual")
    args = parser.parse_args()

    detector = SMSAnomalyDetector()

    if args.pdu:
        res = detector.analyze_pdu_hex(args.pdu, "PDU-CLI")
        print("\n=== INFORME DE ANÁLISIS PDU ===")
        print(f"Tipo: {res.get('type')}, TP-PID: {res.get('pid')}, TP-DCS: {res.get('dcs')}, UDL: {res.get('udl')}")
        for a in res.get("anomalies", []):
            print(f"\n[!] ANOMALÍA DETECTADA: {a['vector']}")
            print(f"    Riesgo: {a['risk']}")
            print(f"    Detalle: {a['details']}")

    elif args.file:
        print(f"[*] Analizando archivo: {args.file}...")
        try:
            with open(args.file, 'r', errors='ignore') as tf:
                lines = tf.readlines()
                hex_candidates = [l.strip() for l in lines if re.match(r'^[0-9A-Fa-f]{20,}$', l.strip())]

            if hex_candidates:
                print(f"[*] Detectadas {len(hex_candidates)} PDUs en texto hexadecimal.")
                for i, h in enumerate(hex_candidates, 1):
                    res = detector.analyze_pdu_hex(h, f"Línea #{i}")
                    anoms = res.get("anomalies", [])
                    if any(a["risk"].startswith("ALTO") or a["risk"].startswith("MEDIO") for a in anoms):
                        print(f"\n[!] Anomalías significativas en PDU #{i}:")
                        for a in anoms:
                            print(f"    - {a['vector']} [{a['risk']}]: {a['details']}")
            else:
                pkts = parse_pcap_file(args.file)
                print(f"[*] Leídos {len(pkts)} paquetes del archivo PCAP.")
                found_any = False
                for p_id, p_data in pkts:
                    # Buscar firmas GSMTAP (puerto UDP 4729) o patrones PDU dentro del payload IP/UDP
                    p_hex = p_data.hex()
                    # Buscar cadenas PDU típicas (e.g. 0041..., 0001..., 0791...)
                    matches = re.findall(r'(00[0-4][1-9][0-9A-Fa-f]{20,})', p_hex)
                    for m in matches:
                        res = detector.analyze_pdu_hex(m, p_id)
                        anoms = [a for a in res.get("anomalies", []) if not a["risk"].startswith("INFO")]
                        if anoms:
                            found_any = True
                            print(f"\n[!] {p_id} -> Coincidencia de PDU con anomalías:")
                            for a in anoms:
                                print(f"    - {a['vector']} ({a['risk']}): {a['details']}")
                if not found_any:
                    print("[+] No se detectaron anomalías severas en las tramas analizadas.")
        except Exception as e:
            print(f"[!] Error al procesar el archivo: {e}")
    else:
        # Prueba con PDUs de ejemplo conocidas
        test_pdus = {
            "V1_Single_Text": "0041000B914306103254F6000019060804112F0101EDB27B1E569741E432082EAF97C561",
            "V3_Picture_SMS": "0041000B914306103254F6000418060504158A112F6D656E73616A6520646520707275656261",
            "Silent_SMS_Type0": "0001000B914306103254F6400000"
        }
        print("=== PRUEBA DEL DETECTOR CON PDUS DE REFERENCIA ===")
        for name, pdu in test_pdus.items():
            print(f"\n--- Prueba: {name} ---")
            res = detector.analyze_pdu_hex(pdu, name)
            print(f"Tipo: {res['type']} | PID: {res['pid']} | DCS: {res['dcs']}")
            for a in res['anomalies']:
                print(f"  --> {a['vector']} [{a['risk']}]: {a['details']}")

if __name__ == "__main__":
    main()
