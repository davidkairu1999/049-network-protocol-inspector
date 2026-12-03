"""Real executable tests against exclusively generated, owned PCAP fixtures."""
from __future__ import annotations

import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import unittest

from fixtures import PAYLOAD_SENTINEL, ethernet_other, ipv4, pcap, tcp, udp


ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("INSPECTOR_BIN", ROOT / "build" / "pcap-inspect")).resolve()
FAULT_BINARY = Path(os.environ.get("INSPECTOR_FAULT_BIN", ROOT / "build" / "pcap-inspect-faults")).resolve()
CLASSES = ("TCP", "UDP", "FRAGMENT", "UNSUPPORTED", "TRUNCATED", "MALFORMED")


class InspectorCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory(prefix="p100-inspect-")
        self.addCleanup(self.scratch.cleanup)
        self.cwd = Path(self.scratch.name).resolve()
        self.path = self.cwd / "synthetic.pcap"

    def invoke(self, data: bytes | None = None, *, summary: bool = False,
               args: list[str] | None = None, fault: str | None = None) -> subprocess.CompletedProcess[bytes]:
        if data is not None:
            self.path.write_bytes(data)
        command = [str(FAULT_BINARY if fault is not None else BINARY)]
        command += args if args is not None else ["--file", str(self.path), *(["--summary"] if summary else [])]
        environment = os.environ.copy()
        if fault is not None:
            environment["P100_INSPECTOR_FAULT"] = fault
        return subprocess.run(command, cwd=self.cwd, capture_output=True, timeout=8,
                              env=environment, check=False)

    def report(self, process: subprocess.CompletedProcess[bytes], status: int = 0
               ) -> tuple[list[dict[str, str]], dict[str, str], dict[str, int]]:
        self.assertEqual(process.returncode, status, process.stderr)
        self.assertEqual(process.stderr, b"")
        self.assertNotIn(PAYLOAD_SENTINEL, process.stdout)
        self.assertNotIn(PAYLOAD_SENTINEL, process.stderr)
        lines = process.stdout.decode("ascii").splitlines()
        self.assertGreaterEqual(len(lines), 2)
        rows = [dict(field.split("=", 1) for field in line.split()) for line in lines[:-2]]
        metadata = dict(field.split("=", 1) for field in lines[-2].split())
        counts = {key: int(value) for key, value in (field.split("=", 1) for field in lines[-1].split())}
        self.assertEqual(set(counts), set(CLASSES))
        self.assertEqual(sum(counts.values()), int(metadata["records"]))
        for index, row in enumerate(rows):
            self.assertEqual(row["record"], str(index))
            self.assertIn(row["class"], CLASSES)
            self.assertNotIn("payload", row)
            if row["class"] not in ("TCP", "UDP"):
                self.assertNotIn("source_port", row)
                self.assertNotIn("destination_port", row)
        return rows, metadata, counts

    def test_four_formats_have_identical_decoded_metadata(self) -> None:
        expected = None
        for endian in ("little", "big"):
            for nano in (False, True):
                with self.subTest(endian=endian, nanoseconds=nano):
                    rows, metadata, counts = self.report(self.invoke(pcap([tcp(), udp()], endian=endian, nanoseconds=nano)))
                    self.assertEqual(metadata["byte_order"], endian)
                    self.assertEqual(metadata["precision"], "nanoseconds" if nano else "microseconds")
                    self.assertEqual(counts["TCP"], 1)
                    self.assertEqual(counts["UDP"], 1)
                    self.assertEqual(rows[0]["source"], "198.51.100.10")
                    self.assertEqual(rows[0]["destination"], "203.0.113.20")
                    self.assertEqual(rows[0]["source_port"], "12000")
                    self.assertEqual(rows[0]["destination_port"], "443")
                    if expected is None:
                        expected = rows
                    self.assertEqual(rows, expected)

    def test_all_six_classes_have_exclusive_counts(self) -> None:
        complete = tcp()
        records = [complete, udp(), ipv4(6, b"\x00", fragment=0x2000), ethernet_other(),
                   (complete[:54], len(complete)), udp(b"", declared_length=7)]
        rows, _, counts = self.report(self.invoke(pcap(records)), status=1)
        self.assertEqual([row["class"] for row in rows], list(CLASSES))
        self.assertEqual(counts, {kind: 1 for kind in CLASSES})
        self.assertIn("source", rows[4])
        self.assertNotIn("tcp_header", rows[4])

    def test_summary_suppresses_records_and_payload(self) -> None:
        rows, metadata, counts = self.report(self.invoke(pcap([tcp(), udp(), ethernet_other()]), summary=True))
        self.assertEqual(rows, [])
        self.assertEqual(metadata["records"], "3")
        self.assertEqual(counts["UNSUPPORTED"], 1)

    def test_options_and_udp_trailing_logical_bytes(self) -> None:
        options = b"\x01" * 40
        rows, _, _ = self.report(self.invoke(pcap([tcp(ip_options=options, tcp_options=options),
                                                  udp(PAYLOAD_SENTINEL, declared_length=8)])))
        self.assertEqual(rows[0]["ip_header"], "60")
        self.assertEqual(rows[0]["tcp_header"], "60")
        self.assertEqual(rows[1]["udp_length"], "8")

    def test_original_capture_precedence_and_zero_capture_records(self) -> None:
        rows, metadata, counts = self.report(self.invoke(pcap([(b"", 0), (b"", 14), (tcp()[:13], 13),
                                                             (tcp()[:13], 60)])), status=1)
        self.assertEqual([row["class"] for row in rows], ["MALFORMED", "TRUNCATED", "MALFORMED", "TRUNCATED"])
        self.assertEqual(metadata["captured_bytes"], "26")
        self.assertEqual(counts["MALFORMED"], 2)

    def test_empty_valid_container_and_empty_invalid_file(self) -> None:
        rows, metadata, counts = self.report(self.invoke(pcap([])))
        self.assertEqual(rows, [])
        self.assertEqual(metadata["records"], "0")
        self.assertEqual(sum(counts.values()), 0)
        process = self.invoke(b"")
        self.assertEqual(process.returncode, 2)
        self.assertEqual(process.stdout, b"")

    def test_global_header_rejections(self) -> None:
        base = pcap([udp()])
        changes = [(0, b"NOPE"), (4, struct.pack("<H", 3)), (6, struct.pack("<H", 3)),
                   (16, struct.pack("<I", 0)), (20, struct.pack("<I", 101)),
                   (20, struct.pack("<I", 0x04000001))]
        for offset, replacement in changes:
            with self.subTest(offset=offset, replacement=replacement):
                data = bytearray(base)
                data[offset:offset + len(replacement)] = replacement
                process = self.invoke(bytes(data))
                self.assertEqual(process.returncode, 2)
                self.assertEqual(process.stdout, b"")
                self.assertIn(b"container error", process.stderr)

    def test_late_container_failure_never_emits_first_record(self) -> None:
        first = pcap([tcp()])
        second = pcap([udp()])[24:]
        variants = [first + second[:-1], first + b"\x00", first + second[:15]]
        bad_timestamp = bytearray(second)
        bad_timestamp[4:8] = struct.pack("<I", 1_000_000)
        variants.append(first + bytes(bad_timestamp))
        bad_original = bytearray(second)
        bad_original[12:16] = struct.pack("<I", 0)
        variants.append(first + bytes(bad_original))
        for data in variants:
            with self.subTest(length=len(data)):
                process = self.invoke(data)
                self.assertEqual(process.returncode, 2)
                self.assertEqual(process.stdout, b"")
                self.assertNotIn(PAYLOAD_SENTINEL, process.stderr)

    def test_timestamp_fraction_boundaries(self) -> None:
        for nano, bound in ((False, 1_000_000), (True, 1_000_000_000)):
            self.report(self.invoke(pcap([udp()], nanoseconds=nano, fraction=bound - 1)))
            process = self.invoke(pcap([udp()], nanoseconds=nano, fraction=bound))
            self.assertEqual(process.returncode, 2)
            self.assertEqual(process.stdout, b"")

    def test_record_capture_and_file_size_quotas(self) -> None:
        frame = ethernet_other(payload=b"")
        _, metadata, counts = self.report(self.invoke(pcap([frame] * 4096), summary=True))
        self.assertEqual(metadata["records"], "4096")
        self.assertEqual(counts["UNSUPPORTED"], 4096)
        process = self.invoke(pcap([frame] * 4097), summary=True)
        self.assertEqual(process.returncode, 2)
        self.assertEqual(process.stdout, b"")
        maximum = frame + b"\x00" * (65535 - len(frame))
        self.report(self.invoke(pcap([maximum]), summary=True))
        process = self.invoke(pcap([maximum + b"\x00"], snaplen=100000), summary=True)
        self.assertEqual(process.returncode, 2)
        self.assertEqual(process.stdout, b"")
        with self.path.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        process = self.invoke()
        self.assertEqual(process.returncode, 2)
        self.assertEqual(process.stdout, b"")
        self.assertIn(b"size limit", process.stderr)

    def test_owned_fixture_and_scratch_remain_unchanged(self) -> None:
        self.path.write_bytes(pcap([tcp(), udp()]))
        sentinel = self.cwd / "sentinel.bin"
        sentinel.write_bytes(b"owned scratch\x00\xff")
        before = {path.name: (path.stat().st_mode, path.stat().st_mtime_ns, path.read_bytes())
                  for path in self.cwd.iterdir()}
        self.report(self.invoke())
        after = {path.name: (path.stat().st_mode, path.stat().st_mtime_ns, path.read_bytes())
                 for path in self.cwd.iterdir()}
        self.assertEqual(before, after)

    def test_nonregular_symlink_and_missing_inputs_reject_promptly(self) -> None:
        self.path.write_bytes(pcap([udp()]))
        directory = self.cwd / "directory"
        directory.mkdir()
        link = self.cwd / "link.pcap"
        link.symlink_to(self.path)
        fifo = self.cwd / "fifo.pcap"
        os.mkfifo(fifo)
        for path in (directory, link, fifo, self.cwd / "missing.pcap"):
            with self.subTest(path=path.name):
                process = self.invoke(args=["--file", str(path)])
                self.assertEqual(process.returncode, 2)
                self.assertEqual(process.stdout, b"")

    def test_help_and_strict_options(self) -> None:
        process = self.invoke(args=["--help"])
        self.assertEqual(process.returncode, 0)
        self.assertIn(b"Offline metadata only", process.stdout)
        for args in ([], ["--file"], ["--file", ""], ["--capture"], ["--help", "extra"],
                     ["--file", str(self.path), "--file", str(self.path)],
                     ["--file", str(self.path), "--summary", "--summary"],
                     ["--file", str(self.path), "--payload"]):
            with self.subTest(args=args):
                process = self.invoke(args=args)
                self.assertEqual(process.returncode, 2)
                self.assertEqual(process.stdout, b"")

    def test_loader_recovers_short_reads_and_eintr(self) -> None:
        data = pcap([tcp(), udp()])
        expected = self.invoke(data)
        self.report(expected)
        for mode in ("short", "eintr", "probe_eintr"):
            with self.subTest(mode=mode):
                process = self.invoke(fault=mode)
                self.report(process)
                self.assertEqual(process.stdout, expected.stdout)

    def test_loader_failure_paths_release_owned_resources(self) -> None:
        self.path.write_bytes(pcap([tcp(), udp()]))
        for mode in ("malloc", "partial_eio", "early_eof", "growth", "probe_eio", "stat", "restat", "changed", "close"):
            with self.subTest(mode=mode):
                process = self.invoke(fault=mode)
                # The test-only driver returns 99 if wrapped allocation/fd ownership leaks.
                self.assertEqual(process.returncode, 2, process.stderr)
                self.assertEqual(process.stdout, b"")
                self.assertTrue(process.stderr)
                self.assertNotIn(b"ownership imbalance", process.stderr)
                self.assertNotIn(PAYLOAD_SENTINEL, process.stderr)

    def test_closed_output_pipe_reports_error(self) -> None:
        self.path.write_bytes(pcap([tcp(), udp()]))
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            process = subprocess.Popen([str(BINARY), "--file", str(self.path)], cwd=self.cwd,
                                       stdout=write_fd, stderr=subprocess.PIPE)
        finally:
            os.close(write_fd)
        try:
            _, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 2)
            self.assertIn(b"output", stderr)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)

    def test_seeded_mutations_never_expose_payload(self) -> None:
        random_source = random.Random(49_100)
        base = pcap([tcp(), udp()])
        for repeat in range(24):
            data = bytearray(base)
            for _ in range(1 + repeat % 3):
                data[random_source.randrange(len(data))] ^= random_source.randrange(1, 256)
            with self.subTest(repeat=repeat):
                process = self.invoke(bytes(data))
                self.assertIn(process.returncode, (0, 1, 2))
                self.assertNotIn(PAYLOAD_SENTINEL, process.stdout + process.stderr)
                if process.returncode == 2:
                    self.assertEqual(process.stdout, b"")
                else:
                    self.report(process, process.returncode)


if __name__ == "__main__":
    unittest.main()
