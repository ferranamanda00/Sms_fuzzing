#!/usr/bin/env python3
"""Suite de regresión del detector y extractor SMS.

Ejecutar:
    python tests/test_anomaly_detector.py
    python -m unittest discover -s tests -p "test_*.py"
"""

from __future__ import annotations

import io
import json
import os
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

import sms_cli_common as common  # noqa: E402
import sms_anomaly_detector as sms  # noqa: E402

TOOL = SCRIPTS / "sms_anomaly_detector.py"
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


GSMTAP_HDR = bytes.fromhex("02040100000000000000000103000000")


def make_gsmtap_packet(tpdu: bytes) -> bytes:
    return eth_ipv4_udp(GSMTAP_HDR + tpdu)


def first_classic_packet() -> bytes:
    ud = bytes.fromhex("060804112f0101") + b"hi"
    return make_gsmtap_packet(make_deliver(udh=True, ud=ud, udl=len(ud)))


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


class TestDetectorFixes(unittest.TestCase):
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

    def test_v1_v4_udh_checks(self):
        d = sms.SMSAnomalyDetector()
        v1 = d.analyze_pdu_bytes(make_deliver(udh=True, ud=bytes.fromhex("060804112f0101") + b"hola", udl=11), "v1")
        self.assertTrue(any("V1" in a["vector"] for a in v1["anomalies"]))
        # V2 eliminado: una referencia CSMS imprimible no se considera anomalía.
        for seq, label in ((1, "v2a"), (2, "v2b")):
            udh = bytes.fromhex("0608044f4b0201") if seq == 1 else bytes.fromhex("0608044f4b0202")
            res = d.analyze_pdu_bytes(make_deliver(udh=True, ud=udh + b"hola", udl=11), label)
            self.assertFalse(any("V2" in a["vector"] for a in res["anomalies"]))
            self.assertEqual(res["anomalies"], [])
        v3 = d.analyze_pdu_bytes(make_deliver(udh=True, ud=bytes.fromhex("060504158a112f") + b"hola", udl=11), "v3")
        self.assertFalse(any("V3" in a["vector"] for a in v3["anomalies"]))
        # V4 dentro de IEI 0x0C
        ied = b"END:IMELODYXYZ"
        udh_0c = bytes([2 + len(ied), 0x0C, len(ied)]) + ied
        v4 = d.analyze_pdu_bytes(make_deliver(udh=True, ud=udh_0c + b"ok", udl=len(udh_0c) + 2), "v4iei")
        self.assertTrue(any("V4" in a["vector"] and "IEI 0x0C" in a["details"] for a in v4["anomalies"]))
        self.assertTrue(any("58595a" in a["details"].lower() for a in v4["anomalies"]))

    def test_csms_invalid_total_seq(self):
        for udh in ("0608044f4b0001", "0608044f4b0000", "0608044f4b0203"):
            res = sms.SMSAnomalyDetector().analyze_pdu_bytes(
                make_deliver(udh=True, ud=bytes.fromhex(udh) + b"x", udl=len(bytes.fromhex(udh)) + 1), "csms")
            self.assertNotIn("error", res)
            self.assertEqual(res["anomalies"], [], udh)

    def test_pid_not_detected(self):
        for pid in (0x7F, 0x80):
            for maker in (make_deliver, make_submit):
                res = sms.SMSAnomalyDetector().analyze_pdu_bytes(
                    maker(pid=pid, dcs=0x00, udl=0), f"pid{pid:02x}")
                self.assertNotIn("error", res)
                self.assertEqual(res["anomalies"], [])

    def test_udl_extra_and_short(self):
        pdu_extra = make_deliver(dcs=0x04, ud=b"ABCD", udl=3, extra=b"X")
        res = sms.SMSAnomalyDetector().analyze_pdu_bytes(pdu_extra, "extra")
        self.assertEqual(len(res["anomalies"]), 1, res["anomalies"])
        self.assertIn("C2", res["anomalies"][0]["vector"])
        self.assertEqual(res["extra_bytes"], b"DX")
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
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bad.json"
            proc = subprocess.run(
                [sys.executable, str(TOOL), "extraer", "--pdu", "ZZ",
                 "--output", str(out)],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            self.assertTrue(json.loads(out.read_text(encoding="utf-8"))["errors"])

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
            # El tráfico que no es GSMTAP/SMPP se descarta por completo
            self.assertEqual(items, [])

    def test_non_sms_traffic_is_skipped(self):
        noise_udp = eth_ipv4_udp(b"x" * 40, dst_port=53)
        noise_tcp = eth_ipv4_tcp(b"GET / HTTP/1.1\r\n\r\n", dst_port=80)
        sms_pkt = first_classic_packet()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mixed.pcap"
            p.write_bytes(build_classic_pcap([noise_udp, noise_tcp, sms_pkt]))
            items = sms.parse_pcap_stream(str(p))
        self.assertEqual(len(items), 1)
        self.assertIn("GSMTAP", items[0][0])
        self.assertTrue(bytes(items[0][1]).startswith(bytes.fromhex("00400b")))


def _build_map_mt_forward_sm_pcap(tpdu: bytes, direct_tpdu: bool = False) -> bytes:
    def tlv(tag, val):
        l = len(val)
        if l < 128:
            lb = bytes([l])
        elif l < 256:
            lb = bytes([0x81, l])
        else:
            lb = bytes([0x82, (l >> 8) & 0xFF, l & 0xFF])
        return bytes([tag]) + lb + val

    rpdu = bytes([0x01, 0x00, 0x01, 0x00, 0x00, len(tpdu)]) + tpdu
    imsi = tlv(0x80, bytes.fromhex("368010010393456F"))
    oa = tlv(0x84, bytes.fromhex("912143658709"))
    sm_rp_ui = tlv(0x04, tpdu if direct_tpdu else rpdu)
    arg = tlv(0x30, imsi + oa + sm_rp_ui)
    invoke = tlv(0xA1, tlv(0x02, b"\x01") + tlv(0x02, bytes([44])) + arg)
    components = tlv(0x6C, invoke)
    tcap_begin = tlv(0x62, tlv(0x48, b"\x12\x34\x56\x78") + components)

    called = bytes([0x0C, 0x92, 0x00])
    calling = bytes([0x0C, 0x92, 0x00])
    called_param = bytes([len(called)]) + called
    calling_param = bytes([len(calling)]) + calling
    data_param = bytes([len(tcap_begin)]) + tcap_begin
    p1 = 3
    p2 = 2 + len(called_param)
    p3 = 1 + len(called_param) + len(calling_param)
    sccp = bytes([0x09, 0x00, p1, p2, p3]) + called_param + calling_param + data_param

    proto_data = struct.pack(">IIBBBB", 1, 2, 3, 0, 0, 0) + sccp
    pad = (4 - (len(proto_data) % 4)) % 4
    m3ua_param = struct.pack(">HH", 0x0210, 4 + len(proto_data)) + proto_data + (b"\x00" * pad)
    m3ua = bytes([0x01, 0x00, 0x01, 0x01]) + struct.pack(">I", 8 + len(m3ua_param)) + m3ua_param

    chunk_val = struct.pack(">IHHi", 1, 1, 0, 3) + m3ua
    chunk = bytes([0, 3]) + struct.pack(">H", 4 + len(chunk_val)) + chunk_val
    chunk += b"\x00" * ((4 - (len(chunk) % 4)) % 4)
    sctp = struct.pack(">HHII", 2905, 2905, 0, 0) + chunk

    ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(sctp), 0, 0, 64, 132, 0,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    ssum = sum(struct.unpack(">" + "H" * (len(ip_hdr) // 2), ip_hdr))
    while ssum >> 16:
        ssum = (ssum & 0xFFFF) + (ssum >> 16)
    csum = (~ssum) & 0xFFFF
    ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(sctp), 0, 0, 64, 132, csum,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    frame = bytes.fromhex("00112233445566778899aabb0800") + ip_hdr + sctp
    return build_classic_pcap([frame])


def _sctp_data_chunk(flags: int, tsn: int, stream_seq: int, ppid: int,
                     user_data: bytes) -> bytes:
    chunk_val = struct.pack(">IHHI", tsn, 1, stream_seq, ppid) + user_data
    chunk = bytes([0, flags]) + struct.pack(">H", 4 + len(chunk_val)) + chunk_val
    chunk += b"\x00" * ((4 - (len(chunk) % 4)) % 4)
    return chunk


def _ipv4_sctp_frame(sctp: bytes) -> bytes:
    ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(sctp), 0, 0, 64, 132, 0,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    ssum = sum(struct.unpack(">" + "H" * (len(ip_hdr) // 2), ip_hdr))
    while ssum >> 16:
        ssum = (ssum & 0xFFFF) + (ssum >> 16)
    csum = (~ssum) & 0xFFFF
    ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(sctp), 0, 0, 64, 132, csum,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return bytes.fromhex("00112233445566778899aabb0800") + ip_hdr + sctp


def _build_sgsap_tlv_payload(tpdu: bytes, standard: bool = True) -> bytes:
    rpdu = bytes([0x01, 0x00, 0x01, 0x00, 0x00, len(tpdu)]) + tpdu
    dtap = bytes([0x09, 0x01, len(rpdu)]) + rpdu
    if standard:
        # TS 29.118 / Autram: mensaje = tipo + IEI + longitud(1) + valor
        imsi_ie = bytes([0x01, 0x04, 0x08, 0x99, 0x00, 0x01, 0x00])
        nas_ie = bytes([0x16, len(dtap)]) + dtap
        return bytes([0x07]) + imsi_ie + nas_ie
    ie = bytes([0x16]) + struct.pack(">H", len(dtap)) + dtap
    return bytes([0x07, 0x00, 0x00, len(ie)]) + ie


def _build_sgsap_dtap_pcap(tpdu: bytes) -> bytes:
    rpdu = bytes([0x01, 0x00, 0x01, 0x00, 0x00, len(tpdu)]) + tpdu
    dtap = bytes([0x09, 0x01, len(rpdu)]) + rpdu
    ie = bytes([0x16]) + struct.pack(">H", len(dtap)) + dtap
    sgsap = bytes([0x07, 0x00, 0x00, len(ie)]) + ie
    chunk_val = struct.pack(">IHHi", 1, 1, 0, 0) + sgsap
    chunk = bytes([0, 3]) + struct.pack(">H", 4 + len(chunk_val)) + chunk_val
    chunk += b"\x00" * ((4 - (len(chunk) % 4)) % 4)
    sctp = struct.pack(">HHII", 29118, 29118, 0, 0) + chunk
    ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(sctp), 0, 0, 64, 132, 0,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    ssum = sum(struct.unpack(">" + "H" * (len(ip_hdr) // 2), ip_hdr))
    while ssum >> 16:
        ssum = (ssum & 0xFFFF) + (ssum >> 16)
    csum = (~ssum) & 0xFFFF
    ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(sctp), 0, 0, 64, 132, csum,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    frame = bytes.fromhex("00112233445566778899aabb0800") + ip_hdr + sctp
    return build_classic_pcap([frame])


class TestPCAPParsers(unittest.TestCase):
    def _synthetic_pcap(self, td, name="sintetica.pcap", packets=None):
        packets = packets or [
            first_classic_packet(),
            make_gsmtap_packet(make_deliver(pid=0x40)),
        ]
        path = Path(td) / name
        path.write_bytes(build_classic_pcap(packets))
        return path

    def test_iter_pcap_stream_es_incremental_y_compatible(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._synthetic_pcap(td)
            stream = sms.iter_pcap_stream(str(path))
            self.assertTrue(hasattr(stream, "__next__"))
            items = list(stream)
            self.assertEqual(len(items), 2)
            self.assertEqual(items, sms.parse_pcap_stream(str(path)))
            # También funciona con PCAPNG
            pkt = first_classic_packet()
            p = Path(td) / "stream.pcapng"
            p.write_bytes(build_pcapng(1, pkt, ">"))
            items_ng = list(sms.iter_pcap_stream(str(p)))
        self.assertEqual(len(items_ng), 1)
        self.assertIn("GSMTAP", items_ng[0][0])

    def test_iter_pcap_stream_reporta_progreso(self):
        events = []
        with tempfile.TemporaryDirectory() as td:
            path = self._synthetic_pcap(td)
            items = list(sms.iter_pcap_stream(
                str(path), lambda current, total: events.append((current, total))))
            size = path.stat().st_size
        self.assertEqual(len(items), 2)
        self.assertTrue(events)
        self.assertEqual(events[0], (0, size))
        self.assertEqual(events[-1], (size, size))
        currents = [current for current, _ in events]
        self.assertEqual(currents, sorted(currents))

    def test_progress_reporter_discreto_en_stderr(self):
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "a.pcap"
            p2 = Path(td) / "b.pcap"
            p1.write_bytes(b"x" * 100)
            p2.write_bytes(b"x" * 100)
            stream = io.StringIO()
            reporter = sms._ProgressReporter(
                [p1, p2], True, sequential=False, stream=stream)
            reporter.update(0, 50)
            reporter.file_done(0)
            reporter.update(1, 100)
            reporter.file_done(1)
            reporter.finish()
            output = stream.getvalue()
            self.assertIn("Progreso", output)
            self.assertIn("archivos 2/2", output)
            self.assertTrue(output.rstrip().endswith("archivos 2/2"))
        # Desactivado no escribe nada
        silent = io.StringIO()
        reporter_off = sms._ProgressReporter([p1], False, stream=silent)
        reporter_off.update(0, 100)
        reporter_off.finish()
        self.assertEqual(silent.getvalue(), "")

    def test_progress_reporter_tty_limpia_la_linea(self):
        class FakeTTY(io.StringIO):
            def isatty(self):
                return True

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "captura.pcap"
            p.write_bytes(b"x" * 100)
            stream = FakeTTY()
            reporter = sms._ProgressReporter(
                [p], True, sequential=True, stream=stream)
            reporter.set_active(0)
            reporter.update(0, 50)
            self.assertIn("\r", stream.getvalue())
            self.assertIn("Progreso", stream.getvalue())
            reporter.finish()
            self.assertTrue(stream.getvalue().endswith("\r\x1b[2K"))

    def test_capture_classic_and_nanoseconds(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._synthetic_pcap(td)
            items = sms.parse_pcap_stream(str(path))
            data = bytearray(path.read_bytes())
            data[0:4] = b"\x4d\x3c\xb2\xa1"
            p = Path(td) / "nano.pcap"
            p.write_bytes(bytes(data))
            items_nano = sms.parse_pcap_stream(str(p))
        self.assertEqual(len(items), 2)
        self.assertEqual(len(items_nano), 2)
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
                self.assertTrue(bytes(item).startswith(bytes.fromhex("00400b914306103254f6")))

    def test_pcapng_idb_linux_sll(self):
        raw_eth = first_classic_packet()
        ip_pkt = raw_eth[14:]
        sll = struct.pack(">HHH", 0, 1, 0) + b"\x00" * 8 + struct.pack(">H", 0x0800) + ip_pkt
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sll.pcapng"
            p.write_bytes(build_pcapng(113, sll, "<"))
            items = sms.parse_pcap_stream(str(p))
        self.assertEqual(len(items), 1)
        self.assertTrue(bytes(items[0][1]).startswith(bytes.fromhex("00400b")))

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
        res = sms.SMSAnomalyDetector().analyze_smpp_message(parsed, "Paquete #1")
        self.assertEqual(res["type"], "SMS-SUBMIT")
        self.assertEqual(res["transport"], "SMPP")
        self.assertTrue(any("V1" in a["vector"] for a in res["anomalies"]))
        res2 = sms.SMSAnomalyDetector().analyze_smpp_message(sms.parse_smpp_pdu(f2), "SMPP")
        self.assertEqual(res2["anomalies"], [])
        self.assertIsNone(sms.parse_smpp_pdu(f1[:-2]))


class TestExtractor(unittest.TestCase):
    def test_decode_gsm7_bit_offset(self):
        packed = pack7([ord("H"), ord("i")], bit_offset=2)
        self.assertEqual(sms.decode_gsm7_septets(packed, 2, bit_offset=2), "Hi")

    def test_extractor_pcap_sintetico_y_sin_packet(self):
        pkt = make_gsmtap_packet(make_deliver(pid=0x40))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a1.pcap"
            p.write_bytes(build_classic_pcap([pkt]))
            out = Path(td) / "extraer.json"
            proc = subprocess.run(
                [sys.executable, str(TOOL), "extraer", "--dir", td,
                 "--output", str(out)],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], "2.0")
        self.assertNotIn("mode", data)
        self.assertEqual(data["summary"]["items"], 1)
        item = data["files"][0]["items"][0]
        self.assertNotIn("packet", item)
        self.assertEqual(item["frame_number"], 1)
        self.assertEqual(item["protocol"], "GSMTAP")
        self.assertEqual(item["transport"], "UDP/4729")
        self.assertEqual(set(item["parse_validation"]),
                         {"exact_length", "expected_bytes", "actual_bytes"})
        self.assertTrue(item["analysis"]["primary_vector"].startswith("A1"))
        self.assertEqual(item["analysis"]["location"], "TP-PID (cabecera TPDU)")
        self.assertNotIn("[", item["anomalies"][0]["details"])

    def test_extractor_v4_iei_0c_ucs2_and_status_report(self):
        extractor = sms.CovertPayloadExtractor()
        ied = b"END:IMELODYXYZ"
        udh_0c = bytes([2 + len(ied), 0x0C, len(ied)]) + ied
        info = extractor.extract_from_pdu(
            make_deliver(udh=True, ud=udh_0c + b"ok", udl=len(udh_0c) + 2), "v4")
        self.assertEqual(info["analysis"]["primary_vector"], "V4 · Melodious Sound (Padding tras END:IMELODY)")
        self.assertEqual(info["analysis"]["location"], "IEI 0x0C (UDH)")
        self.assertEqual(info["analysis"]["decoded_text"], "END:IMELODY")
        self.assertEqual(info["analysis"]["covert_payload_hex"], "58595A")
        ucs2 = "hola".encode("utf-16-be")
        info_u = extractor.extract_from_pdu(
            make_submit(dcs=0x08, ud=ucs2, udl=len(ucs2)), "ucs2")
        self.assertEqual(info_u["analysis"]["decoded_text"], "hola")
        # STATUS-REPORT con campos opcionales y UDH V1
        ud = bytes.fromhex("060804112f0101") + b"hi"
        optional = bytes([0x00, 0x04, len(ud)]) + ud
        sr = make_status_report(pi=0x07, optional=optional, udh=True)
        info_sr = extractor.extract_from_pdu(sr, "sr")
        self.assertNotEqual(info_sr.get("type"), "DESCONOCIDO")
        self.assertTrue(info_sr["analysis"]["primary_vector"].startswith("V1"))
        self.assertEqual(info_sr["analysis"]["covert_payload_hex"], "112F")

    def test_extractor_separa_payload_oculto_del_texto_visible(self):
        ud_post = bytes.fromhex("03260100") + b"END:IMELODY" + bytes.fromhex("DEADBEEF")
        pkt_post = make_gsmtap_packet(
            make_deliver(udh=True, ud=ud_post, udl=len(ud_post)))
        ied = b"END:IMELODYXYZ"
        udh_0c = bytes([2 + len(ied), 0x0C, len(ied)]) + ied
        ud_iei = udh_0c + b"ok"
        pkt_iei = make_gsmtap_packet(
            make_deliver(udh=True, ud=ud_iei, udl=len(ud_iei)))
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "imelody.pcap"
            cap.write_bytes(build_classic_pcap([pkt_post, pkt_iei]))
            out = Path(td) / "imelody.json"
            proc = subprocess.run(
                [sys.executable, str(TOOL), "extraer", "--file", str(cap),
                 "--output", str(out)],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(Path(data["file"]).resolve(), cap.resolve())
        items = [it for f in data["files"] for it in f["items"]]
        self.assertEqual(len(items), 2)
        hexes = [it["analysis"]["covert_payload_hex"] for it in items]
        self.assertIn("DEADBEEF", hexes)
        self.assertIn("58595A", hexes)
        for it in items:
            self.assertTrue(it["analysis"]["primary_vector"].startswith("V4"))
            self.assertEqual(it["analysis"]["decoded_text"], "END:IMELODY")
        locations = {it["analysis"]["location"] for it in items}
        self.assertEqual(locations, {"Carga útil post-UDH", "IEI 0x0C (UDH)"})

    def test_extractor_pcapng(self):
        pkt = first_classic_packet()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cap.pcapng"
            p.write_bytes(build_pcapng(1, pkt, ">"))
            items = sms.parse_pcap_stream(str(p))
            self.assertEqual(len(items), 1)
            ex = sms.CovertPayloadExtractor()
            info = ex.build_info(ex.detector.analyze_pdu_bytes(items[0][1], items[0][0]), items[0][0])
            self.assertTrue(info["analysis"]["primary_vector"].startswith("V1"))


class TestCLI(unittest.TestCase):
    def _run(self, *args, cwd=None):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            cwd=str(cwd) if cwd else str(ROOT),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )

    def _run_saved(self, *args, cwd=None):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.json"
            proc = self._run(*args, "--output", str(out), cwd=cwd)
            data = (json.loads(out.read_text(encoding="utf-8"))
                    if out.exists() else None)
            return proc, data

    def _folder_with_packets(self, td):
        ud = bytes.fromhex("060804112f0101") + b"hi"
        p1 = make_gsmtap_packet(make_deliver(udh=True, ud=ud, udl=len(ud)))
        p2 = make_gsmtap_packet(make_deliver(pid=0x40))
        (Path(td) / "a.pcap").write_bytes(build_classic_pcap([p1]))
        (Path(td) / "b.pcap").write_bytes(build_classic_pcap([p2]))

    def test_extraer_dir_json(self):
        with tempfile.TemporaryDirectory() as td:
            self._folder_with_packets(td)
            proc, data = self._run_saved("extraer", "--dir", td)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(data["schema_version"], "2.0")
        self.assertNotIn("mode", data)
        self.assertEqual(data["summary"]["files"], 2)
        self.assertEqual(data["summary"]["files_with_findings"], 2)
        self.assertEqual(data["summary"]["items"], 2)
        self.assertEqual(data["errors"], [])
        self.assertNotIn("filter", data)
        self.assertNotIn("filter", data["metadata"])
        items = [item for f in data["files"] for item in f["items"]]
        vectors = [item["analysis"]["primary_vector"] for item in items]
        self.assertTrue(any(v.startswith("V1") for v in vectors))
        self.assertTrue(any(v.startswith("A1") for v in vectors))
        for item in items:
            self.assertNotIn("packet", item)
            self.assertEqual(set(item["parse_validation"]),
                             {"exact_length", "expected_bytes", "actual_bytes"})
            self.assertIn("frame_number", item)
            self.assertIn("protocol", item)
            self.assertIn("transport", item)

    def test_extraer_pdu_json_limpio(self):
        pdu = make_deliver(pid=0x40).hex()
        proc, data = self._run_saved("extraer", "--pdu", pdu)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(data["pdu"], pdu)
        self.assertEqual(data["summary"]["pdus_analyzed"], 1)
        item = data["items"][0]
        self.assertIsNone(item["frame_number"])
        self.assertEqual(item["protocol"], "PDU")
        self.assertEqual(item["transport"], "CLI")
        self.assertNotIn("packet", item)
        self.assertEqual(item["analysis"]["location"], "TP-PID (cabecera TPDU)")
        self.assertEqual(data["metadata"], {"smsc_mode": "auto"})

    def test_extraer_pdu_invalida_json_rc1(self):
        proc, data = self._run_saved("extraer", "--pdu", "ZZ")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(data["items"], [])
        self.assertEqual(len(data["errors"]), 1)
        self.assertIsInstance(data["errors"][0], str)
        self.assertNotIn("packet", data)

    def test_extraer_pdu_limpia_sin_items(self):
        limpia = "0001000B914306103254F600000441424344"
        proc, data = self._run_saved("extraer", "--pdu", limpia)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(data["items"], [])
        self.assertEqual(data["summary"]["items"], 0)
        self.assertEqual(data["summary"]["pdus_analyzed"], 1)
        self.assertNotIn("PAYLOAD HEX", proc.stdout)

    def test_extraer_file_obsoleto(self):
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "cap.pcap"
            cap.write_bytes(build_classic_pcap([first_classic_packet()]))
            out = Path(td) / "single.json"
            proc = subprocess.run(
                [sys.executable, str(TOOL), "extraer", "--file", str(cap),
                 "--output", str(out)],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(Path(data["file"]).resolve(), cap.resolve())
        self.assertIsNone(data["directory"])
        self.assertEqual(data["summary"]["items"], 1)
        self.assertEqual(len(data["files"][0]["items"]), 1)

    def test_extraer_solo_ruido_sin_errores(self):
        noise = eth_ipv4_udp(b"x" * 40, dst_port=53)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ruido.pcap"
            p.write_bytes(build_classic_pcap([noise]))
            proc, data = self._run_saved("extraer", "--dir", td)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(data["summary"], {
            "files": 1, "files_with_findings": 0, "pdus_analyzed": 0,
            "items": 0, "correlated_anomalies": 0,
            "packets_read": 1, "sms_candidates": 0,
        })
        self.assertEqual(data["errors"], [])

    def test_dir_inexistente_vacia_y_pcap_invalido_rc1(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            missing, missing_data = self._run_saved(
                "extraer", "--dir", str(td_path / "no_existe"))
            self.assertEqual(missing.returncode, 1, missing.stdout + missing.stderr)
            self.assertEqual(missing.stdout, "")
            self.assertIsNone(missing_data)
            self.assertIn("No existe la carpeta de capturas", missing.stderr)
            empty, empty_data = self._run_saved("extraer", "--dir", str(td_path))
            self.assertEqual(empty.returncode, 1, empty.stdout + empty.stderr)
            self.assertEqual(empty.stdout, "")
            self.assertIsNone(empty_data)
            self.assertIn("No se encontraron archivos", empty.stderr)
            (td_path / "roto.pcap").write_bytes(b"no es un pcap")
            broken, data = self._run_saved("extraer", "--dir", str(td_path))
            self.assertEqual(broken.returncode, 1, broken.stdout + broken.stderr)
            self.assertEqual(broken.stdout, "")
            self.assertTrue(any("formato" in e["error"] for e in data["errors"]))
            for err in data["errors"]:
                self.assertNotIn("packet", err)

    def test_extraer_single_file_inexistente_rc1(self):
        proc, data = self._run_saved("extraer", "--file", "no_existe.pcap")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIsNone(data)
        self.assertIn("No existe el archivo", proc.stderr)

    def test_extraer_jobs_y_progreso(self):
        with tempfile.TemporaryDirectory() as td:
            self._folder_with_packets(td)
            out_seq = Path(td) / "seq.json"
            out_par = Path(td) / "par.json"
            pseq = self._run("extraer", "--dir", td, "--jobs", "1",
                             "--no-progress", "--output", str(out_seq))
            ppar = self._run("extraer", "--dir", td, "--jobs", "2",
                             "--no-progress", "--output", str(out_par))
            self.assertEqual(pseq.returncode, 0, pseq.stdout + pseq.stderr)
            self.assertEqual(ppar.returncode, 0, ppar.stdout + ppar.stderr)
            self.assertEqual(pseq.stdout, "")
            self.assertEqual(ppar.stdout, "")
            self.assertEqual(
                json.loads(out_seq.read_text(encoding="utf-8")),
                json.loads(out_par.read_text(encoding="utf-8")))
            out_prog = Path(td) / "prog.json"
            prog = self._run("extraer", "--dir", td, "--jobs", "2",
                             "--progress", "--output", str(out_prog))
            self.assertEqual(prog.returncode, 0, prog.stdout + prog.stderr)
            self.assertEqual(prog.stdout, "")
            self.assertIn("Progreso", prog.stderr)

    def test_salida_siempre_json_en_archivo(self):
        pdu = make_deliver(pid=0x40).hex()
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "v.json"
            proc = self._run("extraer", "--pdu", pdu, "--output", str(out))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], "2.0")
            self.assertNotIn("mode", payload)
        help_proc = self._run("extraer", "--help")
        self.assertEqual(help_proc.returncode, 0, help_proc.stdout + help_proc.stderr)
        flag_json = "--" + "json"
        flag_no_json = "--no-" + "json"
        self.assertNotIn(flag_json, help_proc.stdout)
        self.assertNotIn(flag_no_json, help_proc.stdout)
        rejected = self._run("extraer", flag_json)
        self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
        root_help = self._run("--help")
        self.assertEqual(root_help.returncode, 0, root_help.stdout + root_help.stderr)
        for removed in ("detectar", "validar", "autotest"):
            self.assertNotIn(removed, root_help.stdout)
            bad = self._run(removed)
            self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)

    def test_carpeta_inexistente_sin_json(self):
        with tempfile.TemporaryDirectory() as td:
            missing = str(Path(td) / "no_existe")
            out = Path(td) / "extraer.json"
            proc = self._run("extraer", "--dir", missing, "--output", str(out))
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertFalse(out.exists())
            self.assertIn("No existe la carpeta de capturas", proc.stderr)


def analyze(pdu: bytes) -> dict:
    return sms.SMSAnomalyDetector().analyze_pdu_bytes(pdu, "test")


def vectors(res: dict) -> list[str]:
    return [a["vector"] for a in res.get("anomalies", [])]


class TestPIDRules(unittest.TestCase):
    def test_a1_deliver_alto_sin_nota_legitimidad(self):
        res = analyze(make_deliver(pid=0x40))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A1", alerts[0]["vector"])
        self.assertNotIn("risk", alerts[0])
        self.assertIn("DELIVER", alerts[0]["details"])
        self.assertNotIn("legítimo", alerts[0]["details"].lower())
        self.assertNotIn("revisar contexto", alerts[0]["details"].lower())

    def test_a1_submit_medio(self):
        res = analyze(make_submit(pid=0x40))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A1", alerts[0]["vector"])
        self.assertIn("SUBMIT", alerts[0]["details"])

    def test_a1_status_report_medio(self):
        res = analyze(make_status_report(pi=0x01, optional=b"\x40"))
        self.assertNotIn("error", res)
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A1", alerts[0]["vector"])
        self.assertIn("STATUS-REPORT", alerts[0]["details"])

    def test_a2_replace_short_message_type_1_a_7(self):
        for pid in range(0x41, 0x48):
            with self.subTest(pid=hex(pid)):
                res = analyze(make_deliver(pid=pid))
                alerts = [a for a in res.get("anomalies", [])
                          if "A2" in a["vector"]]
                self.assertEqual(len(alerts), 1, res)
                self.assertIn(f"Type {pid - 0x40}", alerts[0]["vector"])
        
    def test_a3_device_triggering(self):
        res = analyze(make_deliver(pid=0x48))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A3", alerts[0]["vector"])
        self.assertIn("Device Triggering", alerts[0]["vector"])

    def test_a7_me_data_download(self):
        res = analyze(make_deliver(pid=0x7D))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A7", alerts[0]["vector"])
        self.assertIn("ME Data download", alerts[0]["vector"])

    def test_a8_me_depersonalization(self):
        res = analyze(make_deliver(pid=0x7E))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("A8", alerts[0]["vector"])
        self.assertIn("De-personalization", alerts[0]["vector"])

    def test_smpp_a1_y_a7(self):
        det = sms.SMSAnomalyDetector()
        parsed_submit = sms.parse_smpp_pdu(make_smpp_submit(pid=0x40))
        self.assertIsNotNone(parsed_submit)
        res = det.analyze_smpp_message(parsed_submit, "smpp-submit")
        self.assertEqual(len(res["anomalies"]), 1)
        self.assertIn("A1", res["anomalies"][0]["vector"])

        parsed_deliver = sms.parse_smpp_pdu(
            make_smpp_submit(pid=0x7D, command_id=0x00000005))
        self.assertIsNotNone(parsed_deliver)
        res = det.analyze_smpp_message(parsed_deliver, "smpp-deliver")
        self.assertEqual(len(res["anomalies"]), 1)
        self.assertIn("A7", res["anomalies"][0]["vector"])

        limpio = sms.parse_smpp_pdu(make_smpp_submit(pid=0))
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

    def test_c4_status_report_con_udl_y_sobrantes(self):
        res = analyze(make_status_report(
            pi=0x04, optional=b"\x02OK" + b"\xDE\xAD"))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("C4", alerts[0]["vector"])
        self.assertIn("sobrantes", alerts[0]["vector"])
        self.assertEqual(res["extra_bytes"], b"\xDE\xAD")

    def test_c4_status_report_sin_udl_con_bytes_extra(self):
        res = analyze(make_status_report(pi=0x00, extra=b"XYZ"))
        alerts = res.get("anomalies", [])
        self.assertEqual(len(alerts), 1, alerts)
        self.assertIn("C4", alerts[0]["vector"])
        self.assertIn("sin TP-UDL", alerts[0]["vector"])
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

    def test_v4_sin_sobrantes_no_alerta(self):
        # UDH iMelody + texto con footer, sin bytes extra tras TP-UD
        ud = b"\x03\x26\x01\x00" + b"END:IMELODY"
        res = analyze(make_deliver(pid=0, dcs=0x04, ud=ud, udh=True, udl=len(ud)))
        self.assertEqual(res.get("anomalies"), [])

    def test_vectores_descartados_no_aparecen(self):
        pdus = [
            make_deliver(udh=True, ud=bytes.fromhex("060804112f0101") + b"hi", udl=8),
            make_deliver(pid=0x40),
            make_deliver(pid=0x41),
            make_deliver(pid=0x7D),
            make_submit(dcs=0x08, ud="hola".encode("utf-16-be"), udl=8),
        ]
        for pdu in pdus:
            for vector in vectors(analyze(pdu)):
                self.assertFalse(
                    vector.startswith(("V2", "V3", "V5", "V6", "A4", "A5", "A6",
                                       "A9", "A10", "B", "C1", "C3")),
                    vector)

    def test_sctp_m3ua_map_mt_forward_sm_extracts_tpdu(self):
        tpdu = bytes.fromhex("400b914306103254f60004622151214365800b060804112f0101686f6c61")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "map.pcap"
            p.write_bytes(_build_map_mt_forward_sm_pcap(tpdu))
            items = sms.parse_pcap_stream(str(p))
            self.assertEqual(len(items), 1)
            name, payload = items[0]
            self.assertIn("MAP/mt-forwardSM", name)
            res = sms.SMSAnomalyDetector().analyze_pdu_bytes(payload, name)
            self.assertNotIn("error", res)
            self.assertTrue(any("V1" in a["vector"] for a in res.get("anomalies", [])))

    def test_map_sm_rp_ui_direct_tpdu_extracts_tpdu(self):
        tpdu = bytes.fromhex("040481214340005250828163806904e8329bfd")
        # TPDU SMS-DELIVER directo en sm-RP-UI, sin envoltorio RP-DATA
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "map_direct.pcap"
            p.write_bytes(_build_map_mt_forward_sm_pcap(tpdu, direct_tpdu=True))
            items = list(sms.iter_pcap_stream(str(p)))
        self.assertEqual(len(items), 1)
        self.assertIn("MAP/mt-forwardSM", items[0][0])
        self.assertEqual(items[0][1], tpdu)

    def test_sgsap_nas_dtap_extracts_tpdu(self):
        tpdu = bytes.fromhex("400b914306103254f60004622151214365800b060804112f0101686f6c61")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sgsap.pcap"
            p.write_bytes(_build_sgsap_dtap_pcap(tpdu))
            stats = {}
            items = list(sms.iter_pcap_stream(str(p), stats=stats))
            self.assertEqual(len(items), 1)
            name, payload = items[0]
            self.assertIn("SGsAP", name)
            res = sms.SMSAnomalyDetector().analyze_pdu_bytes(payload, name)
            self.assertTrue(any("V1" in a["vector"] for a in res.get("anomalies", [])))
            self.assertEqual(stats.get("packets_read"), 1)
            self.assertEqual(stats.get("sms_candidates"), 1)

    def test_sgsap_ts29118_tlv_format_extracts_tpdu(self):
        tpdu = bytes.fromhex("400b914306103254f60004622151214365800b060804112f0101686f6c61")
        sgsap = _build_sgsap_tlv_payload(tpdu, standard=True)
        sctp = struct.pack(">HHII", 29118, 29118, 0, 0) + _sctp_data_chunk(
            0x03, 1, 0, 0, sgsap)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sgsap_std.pcap"
            p.write_bytes(build_classic_pcap([_ipv4_sctp_frame(sctp)]))
            items = sms.parse_pcap_stream(str(p))
        self.assertEqual(len(items), 1)
        self.assertIn("SGsAP", items[0][0])
        self.assertEqual(items[0][1], tpdu)

    def test_sctp_fragment_reassembly_extracts_tpdu(self):
        tpdu = bytes.fromhex("400b914306103254f60004622151214365800b060804112f0101686f6c61")
        sgsap = _build_sgsap_tlv_payload(tpdu, standard=True)
        cut = len(sgsap) // 2
        sctp1 = struct.pack(">HHII", 29118, 29118, 0, 0) + _sctp_data_chunk(
            0x02, 10, 0, 0, sgsap[:cut])
        sctp2 = struct.pack(">HHII", 29118, 29118, 0, 0) + _sctp_data_chunk(
            0x01, 11, 0, 0, sgsap[cut:])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "frag.pcap"
            p.write_bytes(build_classic_pcap([
                _ipv4_sctp_frame(sctp1), _ipv4_sctp_frame(sctp2)]))
            items = list(sms.iter_pcap_stream(str(p)))
        self.assertEqual(len(items), 1)
        self.assertIn("Paquete #2", items[0][0])
        self.assertIn("SGsAP", items[0][0])
        self.assertEqual(items[0][1], tpdu)

    def test_sccp_xudt_ludt_extract_sms(self):
        # Construye TCAP/MAP mt-forwardSM mínimo (como en el fixture MAP) y lo envuelve en SCCP XUDT/LUDT.
        tpdu = bytes.fromhex("400b914306103254f60004622151214365800b060804112f0101686f6c61")
        def tlv(tag, val):
            l = len(val)
            if l < 128:
                lb = bytes([l])
            elif l < 256:
                lb = bytes([0x81, l])
            else:
                lb = bytes([0x82, (l >> 8) & 0xFF, l & 0xFF])
            return bytes([tag]) + lb + val
        rpdu = bytes([0x01, 0x00, 0x01, 0x00, 0x00, len(tpdu)]) + tpdu
        imsi = tlv(0x80, bytes.fromhex("368010010393456F"))
        oa = tlv(0x84, bytes.fromhex("912143658709"))
        sm_rp_ui = tlv(0x04, rpdu)
        arg = tlv(0x30, imsi + oa + sm_rp_ui)
        invoke = tlv(0xA1, tlv(0x02, b"\x01") + tlv(0x02, bytes([44])) + arg)
        components = tlv(0x6C, invoke)
        tcap_begin = tlv(0x62, tlv(0x48, b"\x12\x34\x56\x78") + components)
        called = bytes([0x0C, 0x92, 0x00])
        calling = bytes([0x0C, 0x92, 0x00])

        # XUDT: type,class,hop,p1,p2,p3,p4 + params (called, calling, data)
        # pointers relative to pointer position (p3 = data pointer at offset 5)
        called_off = 7
        calling_off = called_off + 1 + len(called)
        data_off = calling_off + 1 + len(calling)
        p1 = called_off - 3
        p2 = calling_off - 4
        p3 = data_off - 5
        p4 = 0
        data_param = bytes([len(tcap_begin)]) + tcap_begin
        xudt = bytes([0x11, 0x01, 0x0F, p1, p2, p3, p4]) + bytes([len(called)]) + called + bytes([len(calling)]) + calling + data_param
        items = sms._extract_tpdus_from_sccp_udt(xudt)
        self.assertEqual(len(items), 1)
        self.assertIn("MAP/mt-forwardSM", items[0][0])
        self.assertEqual(items[0][1], tpdu)

        # LUDT: 2-byte pointers
        lp1 = 8  # after 4 pointers of 2 bytes (offsets 3-10 = 8 bytes), relative to pos3? easier compute
        # build params block
        params = bytes([len(called)]) + called + bytes([len(calling)]) + calling + struct.pack("<H", len(tcap_begin)) + tcap_begin
        # pointer to called at pos 3, to calling at 5, to data at 7, to optional at 9
        # called is at offset 11 (start of params) => pointer at 3 is 11-3 = 8
        # calling at 11+1+len(called) => pointer at 5 is (11+1+len(called)) - 5
        # data at 11+1+len(called)+1+len(calling) => pointer at 7 is that - 7
        called_off = 11
        calling_off = called_off + 1 + len(called)
        data_off = calling_off + 1 + len(calling)
        ludt = bytes([0x13, 0x01, 0x0F])
        ludt += struct.pack("<H", called_off - 3)
        ludt += struct.pack("<H", calling_off - 5)
        ludt += struct.pack("<H", data_off - 7)
        ludt += struct.pack("<H", 0)
        ludt += params
        items2 = sms._extract_tpdus_from_sccp_udt(ludt)
        self.assertEqual(len(items2), 1)
        self.assertIn("MAP/mt-forwardSM", items2[0][0])
        self.assertEqual(items2[0][1], tpdu)


class TestPlanFeatures(unittest.TestCase):
    def _run(self, *args, cwd=None):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            cwd=str(cwd) if cwd else str(ROOT),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )

    def _run_saved(self, *args, cwd=None):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.json"
            proc = self._run(*args, "--output", str(out), cwd=cwd)
            data = (json.loads(out.read_text(encoding="utf-8"))
                    if out.exists() else None)
            return proc, data

    def test_only_filter_y_metadatos_parseo_pdu(self):
        pdu = make_deliver(pid=0x40).hex()
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "a1.json"
            proc = self._run(
                "extraer", "--pdu", pdu, "--only", "A1",
                "--no-progress", "--output", str(out))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertEqual(proc.stderr, "")
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["filter"], ["A1"])
            self.assertEqual(data["metadata"], {"smsc_mode": "auto"})
            self.assertEqual(data["summary"], {
                "files": 0, "files_with_findings": 0, "pdus_analyzed": 1,
                "items": 1, "correlated_anomalies": 0})
            item = data["items"][0]
            self.assertNotIn("packet", item)
            self.assertEqual(set(item["parse_validation"]),
                             {"exact_length", "expected_bytes", "actual_bytes"})
            self.assertEqual(item["parse_validation"]["expected_bytes"],
                             item["parse_validation"]["actual_bytes"])
            self.assertEqual(item["analysis"]["location"], "TP-PID (cabecera TPDU)")

            none_path = Path(td) / "none.json"
            proc2 = self._run(
                "extraer", "--pdu", pdu, "--only", "V4",
                "--no-progress", "--output", str(none_path))
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertEqual(proc2.stdout, "")
            data2 = json.loads(none_path.read_text(encoding="utf-8"))
            self.assertEqual(data2["summary"]["pdus_analyzed"], 1)
            self.assertEqual(data2["summary"]["items"], 0)
            self.assertEqual(data2["items"], [])
            self.assertEqual(data2["filter"], ["V4"])

    def test_json_autoguardado_por_timestamp(self):
        pdu = make_deliver(pid=0x40).hex()
        with tempfile.TemporaryDirectory() as td:
            proc = self._run(
                "extraer", "--pdu", pdu, "--no-progress", cwd=td)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertEqual(proc.stderr, "")
            files = list((Path(td) / "results").glob("sms_extraer_*.json"))
            self.assertEqual(len(files), 1, files)
            self.assertRegex(
                files[0].name, r"^sms_extraer_\d{8}_\d{6}(_\d+)?\.json$")
            data = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual(data["items"][0]["analysis"]["primary_vector"].split(" ")[0], "A1")
            proc2 = self._run(
                "extraer", "--pdu", pdu, "--no-progress", cwd=td)
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertEqual(proc2.stdout, "")
            files2 = list((Path(td) / "results").glob("sms_extraer_*.json"))
            self.assertEqual(len(files2), 2)

    def test_extraer_parse_validation_y_only(self):
        extractor = sms.CovertPayloadExtractor()
        ied = b"END:IMELODYXYZ"
        udh_0c = bytes([2 + len(ied), 0x0C, len(ied)]) + ied
        raw = make_deliver(udh=True, ud=udh_0c + b"ok", udl=len(udh_0c) + 2)
        info = extractor.extract_from_pdu(raw, "Paquete #4 [GSMTAP UDP/4729]")
        pv = info["parse_validation"]
        self.assertEqual(set(pv), {"exact_length", "expected_bytes", "actual_bytes"})
        self.assertNotIn("packet", info)
        self.assertEqual(info["frame_number"], 4)
        self.assertEqual(info["protocol"], "GSMTAP")
        self.assertEqual(info["transport"], "UDP/4729")
        self.assertEqual(info["analysis"]["location"], "IEI 0x0C (UDH)")
        self.assertEqual(info["tpdu"]["message_type"], "SMS-DELIVER")

        pdu = raw.hex()
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "v4.json"
            proc = self._run(
                "extraer", "--pdu", pdu, "--only", "V4",
                "--no-progress", "--output", str(out))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, "")
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["items"], 1)
            self.assertTrue(
                data["items"][0]["analysis"]["primary_vector"].startswith("V4"))
            self.assertEqual(data["filter"], ["V4"])
            self.assertNotIn("filter", data["metadata"])
            out2 = Path(td) / "a1.json"
            proc2 = self._run(
                "extraer", "--pdu", pdu, "--only", "A1",
                "--no-progress", "--output", str(out2))
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertEqual(proc2.stdout, "")
            self.assertEqual(json.loads(out2.read_text(encoding="utf-8"))["items"], [])

    def test_jobs_auto_filtro_carpeta_y_ayuda(self):
        self.assertEqual(
            sms._resolve_jobs("auto", 3),
            max(1, min(os.cpu_count() or 1, 3, 8)))
        self.assertEqual(sms._resolve_jobs("auto", 0), 1)
        self.assertEqual(sms._resolve_jobs(2, 10), 2)

        hdr = GSMTAP_HDR
        pkt_a1 = eth_ipv4_udp(hdr + make_deliver(pid=0x40))
        ud_v1 = bytes.fromhex("060804112f0101") + b"hi"
        pkt_v1 = eth_ipv4_udp(hdr + make_deliver(udh=True, ud=ud_v1, udl=len(ud_v1)))
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "a.pcap").write_bytes(build_classic_pcap([pkt_a1]))
            (td_path / "b.pcap").write_bytes(build_classic_pcap([pkt_v1]))
            seq_out = td_path / "seq.json"
            auto_out = td_path / "auto.json"
            proc_seq = self._run(
                "extraer", "--dir", td, "--jobs", "1", "--no-progress",
                "--output", str(seq_out), cwd=td)
            proc_auto = self._run(
                "extraer", "--dir", td, "--jobs", "auto", "--no-progress",
                "--output", str(auto_out), cwd=td)
            self.assertEqual(proc_seq.returncode, 0, proc_seq.stdout + proc_seq.stderr)
            self.assertEqual(proc_auto.returncode, 0, proc_auto.stdout + proc_auto.stderr)
            self.assertEqual(proc_seq.stdout, "")
            self.assertEqual(proc_auto.stdout, "")
            self.assertEqual(
                json.loads(seq_out.read_text(encoding="utf-8")),
                json.loads(auto_out.read_text(encoding="utf-8")))
            only_out = td_path / "only.json"
            only = self._run(
                "extraer", "--dir", td, "--only", "A1", "--no-progress",
                "--output", str(only_out), cwd=td)
            self.assertEqual(only.returncode, 0, only.stdout + only.stderr)
            self.assertEqual(only.stdout, "")
            od = json.loads(only_out.read_text(encoding="utf-8"))
            self.assertEqual(od["summary"]["files"], 2)
            self.assertEqual(od["summary"]["pdus_analyzed"], 2)
            self.assertEqual(od["summary"]["files_with_findings"], 1)
            self.assertEqual(od["summary"]["items"], 1)
            self.assertEqual(od["filter"], ["A1"])
            self.assertEqual(od["metadata"], {"smsc_mode": "auto"})
            none_out = td_path / "none.json"
            none = self._run(
                "extraer", "--dir", td, "--only", "C2", "--no-progress",
                "--output", str(none_out), cwd=td)
            self.assertEqual(none.returncode, 0, none.stdout + none.stderr)
            self.assertEqual(none.stdout, "")
            nd = json.loads(none_out.read_text(encoding="utf-8"))
            self.assertEqual(nd["summary"]["pdus_analyzed"], 2)
            self.assertEqual(nd["summary"]["items"], 0)

        help_proc = self._run("extraer", "--help")
        self.assertEqual(help_proc.returncode, 0, help_proc.stdout + help_proc.stderr)
        for flag in ("--jobs", "--only", "--output", "--progress", "--no-progress"):
            self.assertIn(flag, help_proc.stdout)
        bad = self._run("extraer", "--jobs", "0")
        self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)

    def test_protocolo_transporte_estructurado_y_errores(self):
        detector = sms.SMSAnomalyDetector()
        extractor = sms.CovertPayloadExtractor()
        smpp_frame = make_smpp_submit(pid=0x40, short_message=b"hi")
        parsed = sms.parse_smpp_pdu(smpp_frame)
        name_smpp = "Paquete #1 [SMPP TCP/2775]"
        res = detector.analyze_smpp_message(parsed, "Paquete #1")
        info_smpp = extractor.build_info(res, name_smpp)
        pv = info_smpp["parse_validation"]
        self.assertEqual(set(pv), {"exact_length", "expected_bytes", "actual_bytes"})
        self.assertEqual(info_smpp["frame_number"], 1)
        self.assertEqual(info_smpp["protocol"], "SMPP")
        self.assertEqual(info_smpp["transport"], "TCP/2775")
        self.assertNotIn("packet", info_smpp)

        tpdu = bytes.fromhex("400b914306103254f60004622151214365800b060804112f0101686f6c61")
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "map.pcap"
            mp.write_bytes(_build_map_mt_forward_sm_pcap(tpdu))
            name, payload = sms.parse_pcap_stream(str(mp))[0]
            res_map = detector.analyze_pdu_bytes(payload, name)
            info_map = extractor.build_info(res_map, name)
            self.assertEqual(info_map["frame_number"], 1)
            self.assertEqual(info_map["protocol"], "MAP/mt-forwardSM")
            self.assertTrue(info_map["transport"].startswith("SCTP/"))
            self.assertEqual(set(info_map["parse_validation"]),
                             {"exact_length", "expected_bytes", "actual_bytes"})

            sp = Path(td) / "sgsap.pcap"
            sp.write_bytes(_build_sgsap_dtap_pcap(tpdu))
            name_s, payload_s = sms.parse_pcap_stream(str(sp))[0]
            res_s = detector.analyze_pdu_bytes(payload_s, name_s)
            info_s = extractor.build_info(res_s, name_s)
            self.assertEqual(info_s["frame_number"], 1)
            self.assertTrue(info_s["protocol"].startswith("SGsAP"))
            self.assertTrue(info_s["transport"].startswith("SCTP/"))

    def test_locations_pid_a3_a7_a8(self):
        extractor = sms.CovertPayloadExtractor()
        for pid in (0x48, 0x7D, 0x7E):
            with self.subTest(pid=hex(pid)):
                res = extractor.detector.analyze_pdu_bytes(
                    make_deliver(pid=pid), "Paquete #2")
                info = extractor.build_info(res, "Paquete #2 [GSMTAP UDP/4729]")
                self.assertEqual(info["analysis"]["location"],
                                 "TP-PID (cabecera TPDU)")
                self.assertNotIn("packet", info)
                self.assertIn("Paquete #2", info["anomalies"][0]["details"])
                self.assertNotIn("[", info["anomalies"][0]["details"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
