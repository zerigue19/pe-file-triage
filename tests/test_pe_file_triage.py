#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests for pe-file-triage — Developer: Zeraig Amine

Small synthetic PE files are built programmatically here (MZ and PE headers,
one section, and a structurally real import table), so no external executable is needed.
Run from the project root:  python -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pe_file_triage as triage  # noqa: E402


def build_synthetic_pe(
    path: Path,
    *,
    dll: bool = False,
    machine: int = 0x8664,
    is_64bit: bool = True,
    overlay: bytes = b"",
    certificate: bool = False,
    section_fill: bytes | None = None,
) -> Path:
    """
    Build a small, structurally valid synthetic PE file:
    One .rdata section at RVA 0x1000 containing an import table for
    KERNEL32.dll with VirtualAllocEx, CreateFileW, and URLDownloadToFileW.
    """
    pe_offset = 0x80
    optional_size = 240 if is_64bit else 224
    size_of_headers = 0x200
    section_raw_offset = 0x200
    section_raw_size = 0x200
    section_rva = 0x1000

    # --- Section contents and import table ---
    section = bytearray(section_raw_size)
    if section_fill:
        for i in range(section_raw_size):
            section[i] = section_fill[i % len(section_fill)]
    # One import descriptor, then an all-zero descriptor
    struct.pack_into("<IIIII", section, 0x00, 0x1040, 0, 0, 0x1080, 0x1060)
    struct.pack_into("<IIIII", section, 0x14, 0, 0, 0, 0, 0)
    # ILT and IAT tables: three functions, then a terminating zero
    thunk_format = "<QQQQ" if is_64bit else "<IIII"
    thunk_values = (0x1090, 0x10B0, 0x10D0, 0)
    struct.pack_into(thunk_format, section, 0x40, *thunk_values)
    struct.pack_into(thunk_format, section, 0x60, *thunk_values)
    # Library name and function names (two hint bytes, then the name)
    section[0x80:0x80 + 13] = b"KERNEL32.dll\x00"
    for offset, name in (
        (0x90, b"VirtualAllocEx\x00"),
        (0xB0, b"CreateFileW\x00"),
        (0xD0, b"URLDownloadToFileW\x00"),
    ):
        struct.pack_into("<H", section, offset, 0)
        section[offset + 2:offset + 2 + len(name)] = name

    # --- Optional header ---
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x20B if is_64bit else 0x10B)
    struct.pack_into("<I", optional, 16, section_rva)  # AddressOfEntryPoint
    if is_64bit:
        struct.pack_into("<Q", optional, 24, 0x140000000)  # ImageBase
    else:
        struct.pack_into("<I", optional, 28, 0x400000)
    struct.pack_into("<I", optional, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", optional, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", optional, 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", optional, 60, size_of_headers)
    struct.pack_into("<H", optional, 68, 3)  # Subsystem: Windows Console
    struct.pack_into("<H", optional, 70, 0x4160)  # ASLR + NX + CFG + HighEntropyVA
    number_of_dirs_offset = 108 if is_64bit else 92
    directories_offset = 112 if is_64bit else 96
    struct.pack_into("<I", optional, number_of_dirs_offset, 16)
    # Import entry (1)
    struct.pack_into("<II", optional, directories_offset + 1 * 8, section_rva, 40)
    # Certificate entry (4): a file offset and size, not an RVA
    certificate_bytes = b""
    if certificate:
        certificate_offset = section_raw_offset + section_raw_size + len(overlay)
        certificate_bytes = struct.pack("<IHH", 16, 0x0200, 0x0002) + b"\x00" * 8
        struct.pack_into(
            "<II", optional, directories_offset + 4 * 8,
            certificate_offset, len(certificate_bytes),
        )

    # --- COFF header and section ---
    characteristics = 0x0002 | 0x0020 | (0x2000 if dll else 0)
    coff = struct.pack(
        "<HHIIIHH", machine, 1, 1_700_000_000, 0, 0, optional_size, characteristics
    )
    section_header = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00", section_raw_size, section_rva,
        section_raw_size, section_raw_offset, 0, 0, 0, 0, 0x40000040,
    )

    # --- DOS header ---
    dos = bytearray(pe_offset)
    dos[0:2] = b"MZ"
    struct.pack_into("<i", dos, 0x3C, pe_offset)

    headers = bytes(dos) + b"PE\x00\x00" + coff + bytes(optional) + section_header
    headers = headers.ljust(size_of_headers, b"\x00")
    path.write_bytes(headers + bytes(section) + overlay + certificate_bytes)
    return path


class EntropyAndHashTests(unittest.TestCase):
    def test_entropy_known_values(self):
        self.assertEqual(triage.shannon_entropy(b""), 0.0)
        self.assertEqual(triage.shannon_entropy(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(triage.shannon_entropy(bytes(range(256))), 8.0, places=6)
        self.assertAlmostEqual(triage.shannon_entropy(b"ab" * 50), 1.0, places=6)

    def test_hashes_known_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "abc.bin"
            target.write_bytes(b"abc")
            hashes = triage.hash_file(target)
        self.assertEqual(
            hashes["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(hashes["sha1"], "a9993e364706816aba3e25717850c26c9cd0d89d")
        self.assertEqual(hashes["md5"], "900150983cd24fb0d6963f7d28e17f72")

    def test_notable_import_category_with_suffix(self):
        self.assertIsNotNone(triage.notable_import_category("VirtualAllocEx"))
        self.assertIsNotNone(triage.notable_import_category("URLDownloadToFileW"))
        self.assertIsNotNone(triage.notable_import_category("ShellExecuteA"))
        self.assertIsNone(triage.notable_import_category("CreateFileW"))


class SyntheticPeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_x64_exe_full_parse(self):
        target = build_synthetic_pe(self.tmp / "sample.exe", overlay=b"OVERLAY-DATA")
        result = triage.analyze_file(target)
        self.assertTrue(result["is_pe"], result["error"])
        self.assertIsNone(result["error"])
        self.assertEqual(len(result["hashes"]["sha256"]), 64)
        pe = result["pe"]
        self.assertEqual(pe["type"], "EXE")
        self.assertEqual(pe["format"], "PE32+")
        self.assertIn("x64", pe["architecture"])
        self.assertEqual(pe["section_count"], 1)
        self.assertEqual(pe["sections"][0]["name"], ".rdata")
        self.assertGreaterEqual(pe["sections"][0]["entropy"], 0.0)
        self.assertLess(pe["sections"][0]["entropy"], 8.0)
        self.assertFalse(pe["authenticode"]["present"])
        self.assertTrue(pe["overlay"]["present"])
        self.assertEqual(pe["overlay"]["size_bytes"], len(b"OVERLAY-DATA"))
        self.assertEqual(len(pe["imports"]), 1)
        self.assertEqual(pe["imports"][0]["library"], "KERNEL32.dll")
        self.assertEqual(
            pe["imports"][0]["functions"],
            ["VirtualAllocEx", "CreateFileW", "URLDownloadToFileW"],
        )
        notable_names = {item["function"] for item in pe["notable_imports"]}
        self.assertEqual(notable_names, {"VirtualAllocEx", "URLDownloadToFileW"})
        self.assertIn("DYNAMIC_BASE (ASLR)", pe["dll_characteristics"])

    def test_arm64_dll(self):
        target = build_synthetic_pe(self.tmp / "sample.dll", dll=True, machine=0xAA64)
        pe = triage.parse_pe(target)
        self.assertEqual(pe["type"], "DLL")
        self.assertEqual(pe["architecture"], "ARM64")
        self.assertFalse(pe["overlay"]["present"])
        self.assertEqual(pe["overlay"]["size_bytes"], 0)

    def test_x86_pe32(self):
        target = build_synthetic_pe(
            self.tmp / "sample32.exe", machine=0x014C, is_64bit=False
        )
        pe = triage.parse_pe(target)
        self.assertEqual(pe["format"], "PE32")
        self.assertIn("x86", pe["architecture"])
        self.assertEqual(pe["image_base"], 0x400000)
        self.assertEqual(
            pe["imports"][0]["functions"],
            ["VirtualAllocEx", "CreateFileW", "URLDownloadToFileW"],
        )

    def test_certificate_present_and_overlay_excludes_it(self):
        target = build_synthetic_pe(
            self.tmp / "signed.exe", overlay=b"12345678", certificate=True
        )
        pe = triage.parse_pe(target)
        self.assertTrue(pe["authenticode"]["present"])
        self.assertTrue(pe["authenticode"]["valid_range"])
        self.assertEqual(pe["authenticode"]["size"], 16)
        # The overlay is only the eight bytes; the certificate table is not counted in it
        self.assertEqual(pe["overlay"]["size_bytes"], 8)

    def test_high_entropy_section(self):
        target = build_synthetic_pe(
            self.tmp / "packed.exe", section_fill=bytes(range(256))
        )
        pe = triage.parse_pe(target)
        self.assertGreater(pe["sections"][0]["entropy"], 7.0)

    def test_non_pe_rejected_but_hashed(self):
        target = self.tmp / "note.txt"
        target.write_bytes(b"hello, not a PE file")
        with self.assertRaises(triage.PeTriageError):
            triage.parse_pe(target)
        result = triage.analyze_file(target)
        self.assertFalse(result["is_pe"])
        self.assertIn("MZ", result["error"])
        self.assertIsNotNone(result["hashes"])

    def test_truncated_and_empty_files(self):
        empty = self.tmp / "empty.exe"
        empty.write_bytes(b"")
        self.assertFalse(triage.analyze_file(empty)["is_pe"])

        truncated = self.tmp / "truncated.exe"
        data = bytearray(64)
        data[0:2] = b"MZ"
        struct.pack_into("<i", data, 0x3C, 0x400)  # PE header beyond the end of the file
        truncated.write_bytes(bytes(data))
        with self.assertRaises(triage.PeTriageError):
            triage.parse_pe(truncated)

    def test_size_limit_and_missing_file(self):
        target = build_synthetic_pe(self.tmp / "big.exe")
        result = triage.analyze_file(target, max_size_bytes=16)
        self.assertFalse(result["is_pe"])
        self.assertIn("exceeds the maximum allowed size", result["error"])
        self.assertIsNone(result["hashes"])

        missing = triage.analyze_file(self.tmp / "does-not-exist.exe")
        self.assertFalse(missing["is_pe"])
        self.assertIn("does not exist", missing["error"])


class ReportAndCliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.sample = build_synthetic_pe(self.tmp / "sample.exe", overlay=b"XYZ")

    def tearDown(self):
        self._tmp.cleanup()

    def test_text_report_english_with_disclaimer(self):
        report = triage.render_text_report([triage.analyze_file(self.sample)])
        self.assertIn("Zeraig Amine", report)
        self.assertIn("VirtualAllocEx", report)
        self.assertIn("indicators for manual review, not a verdict", report)
        self.assertIn("unsigned", report)
        self.assertIn("Overlay: present", report)

    def test_result_is_json_serializable(self):
        payload = json.dumps(triage.analyze_file(self.sample), ensure_ascii=False)
        decoded = json.loads(payload)
        self.assertTrue(decoded["is_pe"])
        self.assertEqual(decoded["pe"]["type"], "EXE")

    def test_cli_text_and_json_and_out(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = triage.main([str(self.sample)])
        self.assertEqual(exit_code, 0)
        self.assertIn("KERNEL32.dll", stdout.getvalue())

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = triage.main(["--json", str(self.sample), str(self.sample)])
        self.assertEqual(exit_code, 0)
        decoded = json.loads(stdout.getvalue())
        self.assertIsInstance(decoded, list)  # Multiple files => a list
        self.assertEqual(len(decoded), 2)

        out_path = self.tmp / "report.json"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = triage.main(["--json", "--out", str(out_path), str(self.sample)])
        self.assertEqual(exit_code, 0)
        self.assertTrue(json.loads(out_path.read_text(encoding="utf-8"))["is_pe"])

    def test_cli_non_pe_exit_code(self):
        target = self.tmp / "plain.py"
        target.write_text("print('hi')\n", encoding="utf-8")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = triage.main([str(target)])
        self.assertEqual(exit_code, 1)
        self.assertIn("could not be parsed as a PE file", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
