#!/usr/bin/env python3
"""Suite de regresión del detector, extractor y validador SMS.

Ejecutar:
    python tests/test_main_anomaly_detector.py
    python -m unittest discover -s tests -p "test_*.py"
"""

from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import sms_main_anomaly_detector as sms  # noqa: E402

CAPTURE = ROOT / "capturas" / "captura_anomalias_sms.pcap"
IMELODY_CAPTURE = ROOT / "capturas" / "captura_imelody_v4.pcap"
TOOL = SCRIPTS / "sms_main_anomaly_detector.py"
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


def pack7(septets: list[int], bit_offset: int = 0) -> bytes:
    total_bits = bit_offset + len(septets) * 7
    out = bytearray((total_bits + 7) // 8)
    bitpos = bit_offset
    for value in septets:
        for j in range(7):
            if (value >> j) & 1:
                pos = bitpos + j
                out[pos // 8] |= 1 << (pos % 8)
        bitpos += 7
    return bytes(out)


def make_deliver(oa: str = "34600123456", pid: int = 0, dcs: int = 0x04,
                 ud: bytes = b"", udh: bool = False, sri: int = 0,
                 udl: int | None = None, extra: bytes = b"") -> bytes:
    fo = (0x40 if udh else 0) | (0x20 if sri else 0)
    if udl is None:
        udl = len(ud)
    return (b"\x00" + bytes([fo]) + encode_addr(oa) +
            bytes([pid, dcs]) + SCTS + bytes([udl]) + ud + extra)


def make_submit(da: str = "34600123456", pid: int = 0, dcs: int = 0x04,
                ud: bytes = b"", udh: bool = False, srr: int = 0, mr: int = 0,
                udl: int | None = None, extra: bytes = b"") -> bytes:
    fo = 0x01 | (0x40 if udh else 0) | (0x20 if srr else 0)
    if udl is None:
        udl = len(ud)
    return (b"\x00" + bytes([fo, mr]) + encode_addr(da) +
            bytes([pid, dcs]) + bytes([udl]) + ud + extra)


def make_status_report(mms: int = 0, ra: str = "34600123456", pi: int = 0,
                       optional: bytes = b"", extra: bytes = b"",
                       udh: bool = False) -> bytes:
    fo = 0x02 | (0x20 if mms else 0) | (0x40 if udh else 0)
    return (b"\x00" + bytes([fo, 0]) + encode_addr(ra) + SCTS + DT +
            b"\x00" + bytes([pi]) + optional + extra)


def make_smpp_submit(source: str = "34600123456", dest: str = "34600123457",
                     pid: int = 0, dcs: int = 0, esm_class: int = 0,
                     short_message: bytes = b"", registered_delivery: int = 0,
                     command_id: int = 0x00000004, seq: int = 1) -> bytes:
    body = (b"\x00" + bytes([1, 1]) + source.encode() + b"\x00" +
            bytes([1, 1]) + dest.encode() + b"\x00" +
            bytes([esm_class, pid, 0]) + b"\x00\x00" +
            bytes([registered_delivery, 0, dcs, 0, len(short_message)]) +
            short_message)
    cmd_len = 16 + len(body)
    return struct.pack(">IIII", cmd_len, command_id, 0, seq) + body


def pcapng_block(block_type: int, body: bytes, endian: str) -> bytes:
    pad = (-len(body)) % 4
    body = body + b"\x00" * pad
    total = 12 + len(body)
    return (struct.pack(endian + "II", block_type, total) + body +
            struct.pack(endian + "I", total))


def build_pcapng(linktype: int, packet: bytes, endian: str = "<") -> bytes:
    shb_body = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb_body = struct.pack(endian + "HHI", linktype, 0, 65535)
    epb_body = struct.pack(endian + "IIIII", 0, 0, 0, len(packet), len(packet)) + packet
    return (pcapng_block(0x0A0D0D0A, shb_body, endian) +
            pcapng_block(0x00000001, idb_body, endian) +
            pcapng_block(0x00000006, epb_body, endian))


def build_classic_pcap(packets: list[bytes], linktype: int = 1,
                       magic: bytes = b"\xd4\xc3\xb2\xa1") -> bytes:
    endian = ">" if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d") else "<"
    out = bytearray(magic + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, linktype))
    for i, pkt in enumerate(packets):
        out += struct.pack(endian + "IIII", i, 0, len(pkt), len(pkt)) + pkt
    return bytes(out)


def first_classic_packet() -> bytes:
    data = CAPTURE.read_bytes()
    incl_len = struct.unpack("<I", data[24 + 8:24 + 12])[0]
    return data[24 + 16:24 + 16 + incl_len]


def eth_ipv4_udp(payload: bytes, dst_port: int = 4729) -> bytes:
    udp = struct.pack(">HHHH", dst_port, dst_port, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02") + udp
    return b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00" + ip


def eth_ipv4_tcp(payload: bytes, dst_port: int = 2775) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", dst_port, dst_port, 0, 0, 0x50, 0x18, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02") + tcp
    return b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00" + ip


class TestAnnexAPDUs(unittest.TestCase):
    def test_all_29_pdus_parse(self):
        cases = sms.parse_annex_a(sms.extract_paragraphs(sms.DEFAULT_DOCX))
        self.assertEqual(len(cases), 29)
        for idx, (label, pdu, _stated) in enumerate(cases, 1):
            detector = sms.SMSAnomalyDetector()
            res = detector.analyze_pdu_hex(" ".join(pdu), f"annex-{idx}")
            self.assertNotIn("error", res, f"{label}: {res.get('error')}")
            self.assertIn(res.get("type"), ("SMS-SUBMIT", "SMS-DELIVER", "SMS-STATUS-REPORT"), label)

    def test_validate_pdus_script(self):
        proc = subprocess.run([sys.executable, str(TOOL), "validar"], capture_output=True, text=True,
                              encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestDetectorFixes(unittest.TestCase):
    def test_capture_only_v1_v2_imelody(self):
        detector = sms.SMSAnomalyDetector()
        items = sms.parse_pcap_stream(str(CAPTURE))
        self.assertEqual(len(items), 5)
        results = [detector.analyze_pdu_bytes(item, pname) for pname, item in items]
        for res in results:
            self.assertNotIn("error", res)
            for a in res["anomalies"]:
                self.assertTrue(a["vector"].startswith(("V1", "V2", "V4")), a)
        corr = detector.finalize_correlation()
        self.assertEqual(corr, [])
        self.assertTrue(any("V1" in a["vector"] for a in results[0]["anomalies"]))
        self.assertTrue(any("V2" in a["vector"] for a in results[1]["anomalies"]))
        self.assertEqual(results[2]["anomalies"], [])
        self.assertEqual(results[3]["user_data_hex"],
                         "03260100454e443a494d454c4f4459414243")
        self.assertTrue(any("V4" in a["vector"] for a in results[3]["anomalies"]))
        self.assertEqual(results[4]["anomalies"], [])

    def test_dcs_08_is_ucs2(self):
        cls = sms.classify_dcs(0x08)
        self.assertEqual(cls["codec"], "ucs2")
        self.assertEqual(sms.classify_dcs(0x04)["codec"], "8bit")
        self.assertEqual(sms.classify_dcs(0x00)["codec"], "7bit")
        self.assertEqual(sms.classify_dcs(0x10)["codec"], "7bit")
        self.assertEqual(sms.classify_dcs(0xF1)["codec"], "7bit")
        self.assertEqual(sms.classify_dcs(0xF5)["codec"], "8bit")
        ucs2 = "hola".encode("utf-16-be")
        res = sms.SMSAnomalyDetector().analyze_pdu_bytes(
            make_deliver(dcs=0x08, ud=ucs2, udl=len(ucs2)), "ucs2")
        self.assertNotIn("error", res)
        self.assertEqual(res["dcs_codec"], "ucs2")
        self.assertEqual(res["benign_text"], "hola")

    def test_v5_not_detected(self):
        d = sms.SMSAnomalyDetector()
        d.analyze_pdu_bytes(make_deliver(dcs=0x00, ud=b"", udl=0), "a")
        d.analyze_pdu_bytes(make_deliver(dcs=0x08, ud=b"", udl=0), "b")
        d.analyze_pdu_bytes(make_deliver(dcs=0x04, ud=b"", udl=0), "c")
        corr = d.finalize_correlation()
        self.assertFalse(any("V5" in a["vector"] for a in corr))

    def test_v6_ignores_status_report_mms(self):
        d = sms.SMSAnomalyDetector()
        for i, mms in enumerate((0, 1, 0, 1)):
            res = d.analyze_pdu_bytes(make_status_report(mms=mms), f"sr{i}")
            self.assertNotIn("error", res)
            self.assertEqual(res["type"], "SMS-STATUS-REPORT")
            self.assertIsNone(res["srr_sri"])
        corr = d.finalize_correlation()
        self.assertFalse(any("V6" in a["vector"] for a in corr))

    def test_v6_not_detected(self):
        d = sms.SMSAnomalyDetector()
        for i, sri in enumerate((0, 1, 0, 1)):
            res = d.analyze_pdu_bytes(make_deliver(dcs=0x00, ud=b"", udl=0, sri=sri), f"d{i}")
            self.assertNotIn("error", res)
        corr = d.finalize_correlation()
        self.assertFalse(any("V6" in a["vector"] for a in corr))

    def test_v1_v2_v4_udh_checks(self):
        d = sms.SMSAnomalyDetector()
        v1 = d.analyze_pdu_bytes(make_deliver(udh=True, ud=bytes.fromhex("060804112f0101") + b"hola", udl=11), "v1")
        self.assertTrue(any("V1" in a["vector"] for a in v1["anomalies"]))
        for seq, label in ((1, "v2a"), (2, "v2b")):
            udh = bytes.fromhex("0608044f4b0201") if seq == 1 else bytes.fromhex("0608044f4b0202")
            res = d.analyze_pdu_bytes(make_deliver(udh=True, ud=udh + b"hola", udl=11), label)
            self.assertTrue(any("V2" in a["vector"] for a in res["anomalies"]))
        v3 = d.analyze_pdu_bytes(make_deliver(udh=True, ud=bytes.fromhex("060504158a112f") + b"hola", udl=11), "v3")
        self.assertFalse(any("V3" in a["vector"] for a in v3["anomalies"]))
        # V4 dentro de IEI 0x0C
        ied = b"END:IMELODYXYZ"
        udh_0c = bytes([2 + len(ied), 0x0C, len(ied)]) + ied
        v4 = d.analyze_pdu_bytes(make_deliver(udh=True, ud=udh_0c + b"ok", udl=len(udh_0c) + 2), "v4iei")
        self.assertTrue(any("V4" in a["vector"] and "IEI 0x0C" in a["vector"] for a in v4["anomalies"]))
        self.assertTrue(any("58595a" in a["details"].lower() for a in v4["anomalies"]))

    def test_csms_invalid_total_seq(self):
        for udh in ("0608044f4b0001", "0608044f4b0000", "0608044f4b0203"):
            res = sms.SMSAnomalyDetector().analyze_pdu_bytes(
                make_deliver(udh=True, ud=bytes.fromhex(udh) + b"x", udl=len(bytes.fromhex(udh)) + 1), "csms")
            self.assertNotIn("error", res)
            self.assertEqual(res["anomalies"], [], udh)

    def test_pid_not_detected(self):
        for pid in (0x7F, 0x80, 0x45, 0x40):
            for maker in (make_deliver, make_submit):
                res = sms.SMSAnomalyDetector().analyze_pdu_bytes(
                    maker(pid=pid, dcs=0x00, udl=0), f"pid{pid:02x}")
                self.assertNotIn("error", res)
                self.assertEqual(res["anomalies"], [])

    def test_udl_extra_and_short(self):
        pdu_extra = make_deliver(dcs=0x04, ud=b"ABCD", udl=3, extra=b"X")
        # make_deliver adds extra after UD while UDL=3 -> 4 bytes en TP-UD sobrantes
        res = sms.SMSAnomalyDetector().analyze_pdu_bytes(pdu_extra, "extra")
        self.assertEqual(res["anomalies"], [])
        self.assertEqual(res["user_data"], b"ABC")
        pdu_short = make_deliver(dcs=0x04, ud=b"AB", udl=5)
        res2 = sms.SMSAnomalyDetector().analyze_pdu_bytes(pdu_short, "short")
        self.assertEqual(res2["anomalies"], [])

    def test_smsc_autodetect_pure_submit(self):
        pdu = "018004912143000000"
        res = sms.SMSAnomalyDetector("auto").analyze_pdu_hex(pdu, "pure")
        self.assertNotIn("error", res)
        self.assertEqual(res["type"], "SMS-SUBMIT")
        self.assertEqual(res["recipient"], "+1234")
        self.assertNotIn("error", sms.SMSAnomalyDetector("no").analyze_pdu_hex(pdu, "pure"))
        self.assertIn("error", sms.SMSAnomalyDetector("yes").analyze_pdu_hex(pdu, "pure"))

    def test_invalid_pdu_hex_errors(self):
        for bad in ("ZZ", "00", "0000", "000200", "0", "00GG41"):
            res = sms.SMSAnomalyDetector().analyze_pdu_hex(bad)
            self.assertIn("error", res, bad)
        proc = subprocess.run([sys.executable, str(TOOL), "detectar", "--pdu", "ZZ"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Error", proc.stdout + proc.stderr)

    def test_gsmtap_port_restriction(self):
        hdr = bytes.fromhex("02040100000000000000000103000000")
        self.assertTrue(sms.is_valid_gsmtap_header(hdr, 4729, 4729))
        self.assertFalse(sms.is_valid_gsmtap_header(hdr, 53, 53))
        raw_udp = eth_ipv4_udp(hdr + b"\x00\x00", dst_port=53)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "udp53.pcap"
            p.write_bytes(build_classic_pcap([raw_udp]))
            items = sms.parse_pcap_stream(str(p))
            self.assertFalse(any("GSMTAP" in name for name, _ in items))


class TestPCAPParsers(unittest.TestCase):
    def test_capture_classic_and_nanoseconds(self):
        items = sms.parse_pcap_stream(str(CAPTURE))
        self.assertEqual(len(items), 5)
        data = bytearray(CAPTURE.read_bytes())
        data[0:4] = b"\x4d\x3c\xb2\xa1"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "nano.pcap"
            p.write_bytes(bytes(data))
            items_nano = sms.parse_pcap_stream(str(p))
            self.assertEqual(len(items_nano), 5)
            self.assertEqual(items_nano[0][1], items[0][1])

    def test_pcapng_little_and_big_endian_and_epb_offset(self):
        pkt = first_classic_packet()
        for endian in ("<", ">"):
            data = build_pcapng(1, pkt, endian)
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / f"x_{'le' if endian == '<' else 'be'}.pcapng"
                p.write_bytes(data)
                items = sms.parse_pcap_stream(str(p))
                self.assertEqual(len(items), 1, endian)
                name, item = items[0]
                self.assertIn("GSMTAP", name)
                self.assertTrue(bytes(item).startswith(bytes.fromhex("0041000b914306103254f6")))

    def test_pcapng_idb_linux_sll(self):
        raw_eth = first_classic_packet()
        ip_pkt = raw_eth[14:]
        sll = struct.pack(">HHH", 0, 1, 0) + b"\x00" * 8 + struct.pack(">H", 0x0800) + ip_pkt
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sll.pcapng"
            p.write_bytes(build_pcapng(113, sll, "<"))
            items = sms.parse_pcap_stream(str(p))
            self.assertEqual(len(items), 1)
            self.assertTrue(bytes(items[0][1]).startswith(bytes.fromhex("0041000b")))

    def test_smpp_multiple_frames_and_analysis(self):
        f1 = make_smpp_submit(esm_class=0x40, short_message=bytes.fromhex("060804112f0101") + b"hi")
        f2 = make_smpp_submit(pid=0x7F, seq=2)
        pkt = eth_ipv4_tcp(f1 + f2)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "smpp.pcap"
            p.write_bytes(build_classic_pcap([pkt]))
            items = sms.parse_pcap_stream(str(p))
            self.assertEqual(len(items), 2)
            self.assertTrue(all(isinstance(it, dict) for _, it in items))
        parsed = sms.parse_smpp_pdu(f1)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["short_message"], bytes.fromhex("060804112f0101") + b"hi")
        res = sms.SMSAnomalyDetector().analyze_smpp_message(parsed, "smpp1")
        self.assertEqual(res["type"], "SMS-SUBMIT")
        self.assertEqual(res["transport"], "SMPP")
        self.assertTrue(any("V1" in a["vector"] for a in res["anomalies"]))
        res2 = sms.SMSAnomalyDetector().analyze_smpp_message(sms.parse_smpp_pdu(f2), "smpp2")
        self.assertEqual(res2["anomalies"], [])
        self.assertIsNone(sms.parse_smpp_pdu(f1[:-2]))


class TestExtractor(unittest.TestCase):
    def test_decode_gsm7_bit_offset(self):
        packed = pack7([ord("H"), ord("i")], bit_offset=2)
        self.assertEqual(sms.decode_gsm7_septets(packed, 2, bit_offset=2), "Hi")

    def test_extractor_capture_output_and_packet4(self):
        extractor = sms.CovertPayloadExtractor()
        items = sms.parse_pcap_stream(str(CAPTURE))
        infos = [extractor.build_info(extractor.detector.analyze_pdu_bytes(item, name), name)
                 for name, item in items]
        self.assertEqual(len(infos), 5)
        self.assertTrue(infos[0]["vector"].startswith("V1"))
        self.assertTrue(infos[1]["vector"].startswith("V2"))
        self.assertTrue(infos[2]["vector"].startswith("Sin anomalía"))
        self.assertEqual(infos[2]["covert_payload_hex"], "")
        self.assertTrue(infos[3]["vector"].startswith("V4"))
        self.assertEqual(infos[3]["covert_payload_hex"], "414243")
        self.assertEqual(infos[3]["covert_payload_ascii"], "ABC")
        self.assertEqual(infos[4]["covert_payload_hex"], "")
        self.assertEqual(infos[4]["benign_text"], "")

        proc = subprocess.run([sys.executable, str(TOOL), "extraer"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PAYLOAD HEX   : 0x414243", proc.stdout)
        self.assertIn("PAYLOAD HEX   : N/A", proc.stdout)
        self.assertNotIn("0xN/A", proc.stdout)

    def test_extractor_v4_iei_0c_ucs2_and_status_report(self):
        extractor = sms.CovertPayloadExtractor()
        ied = b"END:IMELODYXYZ"
        udh_0c = bytes([2 + len(ied), 0x0C, len(ied)]) + ied
        info = extractor.extract_from_pdu(
            make_deliver(udh=True, ud=udh_0c + b"ok", udl=len(udh_0c) + 2), "v4")
        self.assertIn("IEI 0x0C", info["vector"])
        self.assertEqual(info["covert_payload_hex"], "58595A")
        ucs2 = "hola".encode("utf-16-be")
        info_u = extractor.extract_from_pdu(
            make_submit(dcs=0x08, ud=ucs2, udl=len(ucs2)), "ucs2")
        self.assertEqual(info_u["benign_text"], "hola")
        # STATUS-REPORT con campos opcionales y UDH V1
        ud = bytes.fromhex("060804112f0101") + b"hi"
        optional = bytes([0x00, 0x04, len(ud)]) + ud
        sr = make_status_report(pi=0x07, optional=optional, udh=True)
        info_sr = extractor.extract_from_pdu(sr, "sr")
        self.assertNotEqual(info_sr.get("type"), "DESCONOCIDO")
        self.assertTrue(info_sr["vector"].startswith("V1"))
        self.assertEqual(info_sr["covert_payload_hex"], "112F")

    def test_imelody_capture_v4(self):
        items = sms.parse_pcap_stream(str(IMELODY_CAPTURE))
        self.assertEqual(len(items), 4)
        extractor = sms.CovertPayloadExtractor()
        infos = [extractor.build_info(extractor.detector.analyze_pdu_bytes(item, name), name)
                 for name, item in items]
        payloads = [info["covert_payload_hex"] for info in infos
                    if info["vector"].startswith("V4")]
        self.assertEqual(len(payloads), 3)
        self.assertIn("464C41477B694D656C6F64795F457866696C74726174696F6E5F323032367D", payloads)
        self.assertIn("DEADBEEFCAFEBABEDEAD", payloads)
        self.assertIn("454D535F5345435245545F44415441", payloads)

    def test_extractor_pcapng(self):
        pkt = first_classic_packet()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cap.pcapng"
            p.write_bytes(build_pcapng(1, pkt, ">"))
            items = sms.parse_pcap_stream(str(p))
            self.assertEqual(len(items), 1)
            ex = sms.CovertPayloadExtractor()
            info = ex.build_info(ex.detector.analyze_pdu_bytes(items[0][1], items[0][0]), items[0][0])
            self.assertTrue(info["vector"].startswith("V1"))


class TestCLI(unittest.TestCase):
    def test_detector_capture_summary(self):
        proc = subprocess.run([sys.executable, str(TOOL), "detectar", "--file", str(CAPTURE)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertNotIn("V5", proc.stdout)
        self.assertNotIn("V3", proc.stdout)
        self.assertNotIn("V6", proc.stdout)
        self.assertIn("Anomalías de riesgo ALTO/CRÍTICO: 3", proc.stdout)
        self.assertIn("Anomalías de riesgo MEDIO: 0", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)