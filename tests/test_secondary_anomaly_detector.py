#!/usr/bin/env python3
"""Suite de pruebas del detector de vulnerabilidades SMS complementarias.

Cubre las reglas A1, A2, A3, A7, A8, C2 y C4, y comprueba que los vectores
descartados (V1/V2/V4, V3/V5/V6, A4-A6, A9-A10, B, C1 y C3) no alertan.

Ejecutar:
    python tests/test_secondary_anomaly_detector.py
    python -m unittest discover -s tests -p "test_*.py"
"""

from __future__ import annotations

import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import sms_main_anomaly_detector as base  # noqa: E402
import sms_secondary_anomaly_detector as vuln  # noqa: E402

CAPTURE = ROOT / "capturas" / "captura_anomalias_sms.pcap"
IMELODY_CAPTURE = ROOT / "capturas" / "captura_imelody_v4.pcap"
TOOL = SCRIPTS / "sms_secondary_anomaly_detector.py"
SCTS = bytes.fromhex("62215121436580")
DT = bytes.fromhex("62215121446580")


def encode_addr(digits: str) -> bytes:
    body = digits.lstrip("+")
    out = bytearray()
    for i in range(0, len(body), 2):
        lo = int(body[i])
        hi = int(body[i + 1]) if i + 1 < len(body) else 0xF
        out.append((hi << 4) | lo)
    return bytes([len(body), 0x91]) + bytes(out)


def make_deliver(oa: str = "34600123456", pid: int = 0, dcs: int = 0x04,
                 ud: bytes = b"", udh: bool = False, udl: int | None = None,
                 extra: bytes = b"") -> bytes:
    fo = 0x40 if udh else 0
    if udl is None:
        udl = len(ud)
    return (b"\x00" + bytes([fo]) + encode_addr(oa) +
            bytes([pid, dcs]) + SCTS + bytes([udl]) + ud + extra)


def make_submit(da: str = "34600123456", pid: int = 0, dcs: int = 0x04,
                ud: bytes = b"", udh: bool = False, udl: int | None = None,
                extra: bytes = b"") -> bytes:
    fo = 0x01 | (0x40 if udh else 0)
    if udl is None:
        udl = len(ud)
    return (b"\x00" + bytes([fo, 0]) + encode_addr(da) +
            bytes([pid, dcs]) + bytes([udl]) + ud + extra)


def make_status_report(pi: int = 0, optional: bytes = b"",
                       extra: bytes = b"") -> bytes:
    return (b"\x00\x02\x00" + encode_addr("34600123456") +
            SCTS + DT + b"\x00" + bytes([pi]) + optional + extra)


def make_smpp_submit(source: str = "34600123456",
                     dest: str = "34600123457", pid: int = 0,
                     dcs: int = 0, esm_class: int = 0,
                     short_message: bytes = b"", command_id: int = 0x00000004,
                     seq: int = 1) -> bytes:
    body = (b"\x00" + bytes([1, 1]) + source.encode() + b"\x00" +
            bytes([1, 1]) + dest.encode() + b"\x00" +
            bytes([esm_class, pid, 0]) + b"\x00\x00" +
            bytes([0, 0, dcs, 0, len(short_message)]) + short_message)
    cmd_len = 16 + len(body)
    return struct.pack(">IIII", cmd_len, command_id, 0, seq) + body


def analyze(pdu: bytes) -> dict:
    return vuln.SMSVulnerabilityDetector().analyze_pdu_bytes(pdu, "test")


def vectors(res: dict) -> list[str]:
    return [a["vector"] for a in res.get("anomalies", [])]


class TestPIDRules(unittest.TestCase):
    def test_a1_deliver_alto_sin_nota_legitimidad(self):
        res = analyze(make_deliver(pid=0x40))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A1", alerts[0]["vector"])
        self.assertIn("ALTO", alerts[0]["risk"])
        self.assertIn("DELIVER", alerts[0]["details"])
        self.assertNotIn("legítimo", alerts[0]["details"].lower())
        self.assertNotIn("revisar contexto", alerts[0]["details"].lower())

    def test_a1_submit_medio(self):
        res = analyze(make_submit(pid=0x40))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A1", alerts[0]["vector"])
        self.assertIn("MEDIO", alerts[0]["risk"])
        self.assertNotIn("ALTO", alerts[0]["risk"])
        self.assertIn("SUBMIT", alerts[0]["details"])

    def test_a1_status_report_medio(self):
        res = analyze(make_status_report(pi=0x01, optional=b"\x40"))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A1", alerts[0]["vector"])
        self.assertIn("MEDIO", alerts[0]["risk"])
        self.assertIn("STATUS-REPORT", alerts[0]["details"])

    def test_a2_replace_short_message_type_1_a_7(self):
        for pid in range(0x41, 0x48):
            with self.subTest(pid=hex(pid)):
                res = analyze(make_deliver(pid=pid))
                alerts = [a for a in res.get("anomalies", [])
                          if "A2" in a["vector"]]
                self.assertEqual(len(alerts), 1, res)
                self.assertIn(f"Type {pid - 0x40}", alerts[0]["vector"])
                self.assertIn("MEDIO", alerts[0]["risk"])

    def test_a3_device_triggering(self):
        res = analyze(make_deliver(pid=0x48))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A3", alerts[0]["vector"])
        self.assertIn("Device Triggering", alerts[0]["vector"])
        self.assertIn("ALTO", alerts[0]["risk"])

    def test_a7_me_data_download(self):
        res = analyze(make_deliver(pid=0x7D))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A7", alerts[0]["vector"])
        self.assertIn("ME Data download", alerts[0]["vector"])
        self.assertIn("ALTO", alerts[0]["risk"])

    def test_a8_me_depersonalization(self):
        res = analyze(make_deliver(pid=0x7E))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A8", alerts[0]["vector"])
        self.assertIn("De-personalization", alerts[0]["vector"])
        self.assertIn("ALTO", alerts[0]["risk"])

    def test_smpp_a1_y_a7(self):
        det = vuln.SMSVulnerabilityDetector()
        parsed_submit = base.parse_smpp_pdu(make_smpp_submit(pid=0x40))
        self.assertIsNotNone(parsed_submit)
        res = det.analyze_smpp_message(parsed_submit, "smpp-submit")
        self.assertEqual(len(res["anomalies"]), 1)
        self.assertIn("A1", res["anomalies"][0]["vector"])
        self.assertIn("MEDIO", res["anomalies"][0]["risk"])

        parsed_deliver = base.parse_smpp_pdu(
            make_smpp_submit(pid=0x7D, command_id=0x00000005))
        self.assertIsNotNone(parsed_deliver)
        res = det.analyze_smpp_message(parsed_deliver, "smpp-deliver")
        self.assertEqual(len(res["anomalies"]), 1)
        self.assertIn("A7", res["anomalies"][0]["vector"])
        self.assertIn("ALTO", res["anomalies"][0]["risk"])

        limpio = base.parse_smpp_pdu(make_smpp_submit(pid=0))
        self.assertIsNotNone(limpio)
        res = det.analyze_smpp_message(limpio, "smpp-limpio")
        self.assertEqual(res["anomalies"], [])


class TestLengthRules(unittest.TestCase):
    def test_c2_deliver_8bit_bytes_sobrantes(self):
        extra = bytes.fromhex("DEADBEEF")
        res = analyze(make_deliver(pid=0, dcs=0x04, ud=b"OK", udl=2,
                                   extra=extra))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("C2", alerts[0]["vector"])
        self.assertIn("MEDIO", alerts[0]["risk"])
        self.assertEqual(res["extra_bytes"], extra)
        self.assertEqual(res["extra_hex"], "deadbeef")
        self.assertEqual(res["benign_text"], "OK")
        self.assertIn("DEADBEEF", alerts[0]["details"].upper())

    def test_c2_submit_bytes_sobrantes(self):
        res = analyze(make_submit(pid=0, dcs=0x04, ud=b"OK", udl=2,
                                  extra=b"\x01\x02\x03"))
        self.assertEqual(len(res["anomalies"]), 1)
        self.assertIn("C2", res["anomalies"][0]["vector"])
        self.assertEqual(res["extra_bytes"], b"\x01\x02\x03")

    def test_c2_7bit_bytes_sobrantes(self):
        # "OK" empaquetado en GSM 7-bit (2 septetos -> 2 bytes)
        res = analyze(make_deliver(pid=0, dcs=0x00, ud=b"\xCF\x25", udl=2,
                                   extra=b"\xAA"))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("C2", alerts[0]["vector"])
        self.assertEqual(res["extra_bytes"], b"\xAA")
        self.assertEqual(res["benign_text"], "OK")

    def test_c2_sin_sobrantes_no_alerta(self):
        res = analyze(make_deliver(pid=0, dcs=0x04, ud=b"OK", udl=2))
        self.assertEqual(res.get("anomalies"), [])

    def test_c4_status_report_truncado(self):
        res = analyze(make_status_report(pi=0x04, optional=b"\x05AB"))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("C4", alerts[0]["vector"])
        self.assertIn("truncado", alerts[0]["vector"])
        self.assertIn("ALTO", alerts[0]["risk"])

    def test_c4_status_report_con_udl_y_sobrantes(self):
        res = analyze(make_status_report(
            pi=0x04, optional=b"\x02OK" + b"\xDE\xAD"))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("C4", alerts[0]["vector"])
        self.assertIn("sobrantes", alerts[0]["vector"])
        self.assertIn("MEDIO", alerts[0]["risk"])
        self.assertEqual(res["extra_bytes"], b"\xDE\xAD")

    def test_c4_status_report_sin_udl_con_bytes_extra(self):
        res = analyze(make_status_report(pi=0x00, extra=b"XYZ"))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("C4", alerts[0]["vector"])
        self.assertIn("sin TP-UDL", alerts[0]["vector"])
        self.assertIn("MEDIO", alerts[0]["risk"])
        self.assertEqual(res["extra_bytes"], b"XYZ")

    def test_c4_status_report_valido_no_alerta(self):
        self.assertEqual(analyze(make_status_report(pi=0x00)).get("anomalies"), [])
        self.assertEqual(
            analyze(make_status_report(pi=0x04, optional=b"\x02OK")).get("anomalies"),
            [])
        # STATUS-REPORT con PID opcional 0x40 -> solo A1, sin C4
        res = analyze(make_status_report(pi=0x01, optional=b"\x40"))
        self.assertEqual(vectors(res), [a for a in vectors(res) if "A1" in a])
        self.assertEqual(len(vectors(res)), 1)


class TestDiscardedDoNotAlert(unittest.TestCase):
    def test_pid_descartados(self):
        for pid in (0x5E, 0x5F, 0x7C, 0x7F, 0x80, 0xBF):
            with self.subTest(pid=hex(pid)):
                res = analyze(make_deliver(pid=pid))
                self.assertNotIn("error", res)
                self.assertEqual(res.get("anomalies"), [])

    def test_c1_udl_mayor_que_bytes_no_alerta(self):
        res = analyze(make_deliver(pid=0, dcs=0x04, ud=b"OK", udl=5))
        self.assertNotIn("error", res)
        self.assertEqual(res.get("anomalies"), [])

    def test_c3_bits_reservados_tp_pi_no_alerta(self):
        for pi in (0x08, 0x10, 0xF8):
            with self.subTest(pi=hex(pi)):
                res = analyze(make_status_report(pi=pi))
                self.assertNotIn("error", res)
                self.assertEqual(res.get("anomalies"), [])

    def test_b_udh_malformado_no_alerta(self):
        # UDHL=5 pero solo hay 3 bytes de UDH; DCS 8 bits y longitudes exactas
        ud = b"\x05\x24\x01\x02"
        res = analyze(make_deliver(pid=0, dcs=0x04, ud=ud, udh=True, udl=len(ud)))
        self.assertNotIn("error", res)
        self.assertEqual(res.get("anomalies"), [])

    def test_v1_captura_no_alerta(self):
        det = vuln.SMSVulnerabilityDetector()
        results = det.analyze_file(str(CAPTURE))
        by_name = dict(results)
        for pkt in ("Paquete #1 [GSMTAP UDP/4729]", "Paquete #2 [GSMTAP UDP/4729]",
                    "Paquete #3 [GSMTAP UDP/4729]"):
            self.assertEqual(by_name[pkt].get("anomalies"), [], pkt)

    def test_v4_sin_sobrantes_no_alerta(self):
        # UDH iMelody + texto con footer, sin bytes extra tras TP-UD
        ud = b"\x03\x26\x01\x00" + b"END:IMELODY"
        res = analyze(make_deliver(pid=0, dcs=0x04, ud=ud, udh=True, udl=len(ud)))
        self.assertEqual(res.get("anomalies"), [])
        det = vuln.SMSVulnerabilityDetector()
        for _name, res in det.analyze_file(str(IMELODY_CAPTURE)):
            self.assertNotIn("error", res)
            self.assertEqual(res.get("anomalies"), [])

    def test_ningun_vector_del_script_principal(self):
        det = vuln.SMSVulnerabilityDetector()
        for _name, res in det.analyze_file(str(CAPTURE)):
            for vector in vectors(res):
                self.assertFalse(vector.startswith("V"), vector)
                for descartado in ("A4", "A5", "A6", "A9", "A10", "B1",
                                   "B2", "B3", "B4", "B5", "B6", "C1", "C3"):
                    self.assertNotIn(descartado, vector)


class TestCaptureAndCLI(unittest.TestCase):
    def test_captura_principal_alertas_esperadas(self):
        det = vuln.SMSVulnerabilityDetector()
        results = det.analyze_file(str(CAPTURE))
        self.assertEqual(len(results), 5)
        by_name = dict(results)
        for name, res in results:
            self.assertNotIn("error", res, name)

        p4 = by_name["Paquete #4 [GSMTAP UDP/4729]"]
        self.assertEqual(len(p4["anomalies"]), 1)
        self.assertIn("C2", p4["anomalies"][0]["vector"])
        self.assertEqual(p4["extra_bytes"], b"D")

        p5 = by_name["Paquete #5 [GSMTAP UDP/4729]"]
        self.assertEqual(len(p5["anomalies"]), 1)
        self.assertIn("A1", p5["anomalies"][0]["vector"])
        self.assertIn("MEDIO", p5["anomalies"][0]["risk"])

        total = sum(len(res.get("anomalies", [])) for _, res in results)
        self.assertEqual(total, 2)

    def test_cli_detectar_captura(self):
        proc = subprocess.run(
            [sys.executable, str(TOOL), "detectar", "--file", str(CAPTURE)],
            cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("A1", proc.stdout)
        self.assertIn("C2", proc.stdout)
        self.assertIn("Alertas totales registradas: 2", proc.stdout)

    def test_cli_detectar_pdu_a1_rc2(self):
        pdu = make_deliver(pid=0x40).hex()
        proc = subprocess.run(
            [sys.executable, str(TOOL), "detectar", "--pdu", pdu],
            cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("A1", proc.stdout)

    def test_cli_detectar_pdu_limpia_rc0(self):
        pdu = make_deliver(pid=0, dcs=0x04, ud=b"OK", udl=2).hex()
        proc = subprocess.run(
            [sys.executable, str(TOOL), "detectar", "--pdu", pdu],
            cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Sin alertas", proc.stdout)

    def test_cli_errores_rc1(self):
        for extra_args in ([], ["--pdu", "ZZ"], ["--file", "no_existe.pcap"]):
            with self.subTest(args=extra_args):
                proc = subprocess.run(
                    [sys.executable, str(TOOL), "detectar", *extra_args],
                    cwd=str(ROOT), capture_output=True, text=True,
                    encoding="utf-8", errors="replace")
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_cli_autotest(self):
        proc = subprocess.run(
            [sys.executable, str(TOOL), "autotest"],
            cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("FAIL", proc.stdout)
        self.assertGreaterEqual(proc.stdout.count("[OK]"), 7)


if __name__ == "__main__":
    unittest.main(verbosity=2)