import hashlib
import json
import shutil
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from engines.binary import MAX_BINARY_BYTES, BinaryValidationError, detect_format, inspect_binary
from security import run_rules, validate_ai_findings

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


class BinaryMetadataTests(TestCase):
    def test_elf_file_signature_and_hash(self):
        path = SAMPLES / "bin/vulnerable.elf"
        if not path.is_file():
            self.skipTest("Build classroom fixtures with ./samples/build.sh elf.")
        data = path.read_bytes()
        self.assertEqual(detect_format(data), "ELF")
        result = inspect_binary(path)
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["size"], len(data))
        self.assertTrue(result["entry_point"])
        self.assertIn("strcpy", {item["name"] for item in result["imports"]})

    def test_pe_file_signature_and_imports(self):
        path = SAMPLES / "bin/vulnerable.exe"
        if not path.is_file():
            path = SAMPLES / "bin/supplemental/vulnerable.exe"
        if not path.is_file():
            self.skipTest("Build a MinGW or supplemental Windows PE fixture.")
        self.assertEqual(detect_format(path.read_bytes()), "PE")
        result = inspect_binary(path)
        self.assertEqual(result["kind"], "EXE")
        self.assertTrue(result["entry_point"])
        self.assertIn("strcpy", {item["name"] for item in result["imports"]})

    def test_writable_executable_section_uses_verified_pe_flags(self):
        sample = SAMPLES / "bin/corrected.exe"
        if not sample.is_file():
            self.skipTest("Build the corrected classroom PE fixture.")
        original = inspect_binary(sample)
        self.assertNotIn("R007", {row["rule_id"] for row in run_rules({"metadata": original})})
        data = bytearray(sample.read_bytes())
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        first_section = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
        flags = struct.unpack_from("<I", data, first_section + 36)[0]
        struct.pack_into("<I", data, first_section + 36, flags | 0xA0000000)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "header-test.exe"
            path.write_bytes(data)
            evidence = {"metadata": inspect_binary(path)}
        finding = next(row for row in run_rules(evidence) if row["rule_id"] == "R007")
        claim = {"rule_id": "R007", "evidence_ids": [finding["target"]], "rationale": "Both flags are set."}
        accepted = validate_ai_findings([claim], evidence)["accepted"]
        self.assertEqual(accepted[0]["evidence"], finding["evidence"])
        self.assertEqual(accepted[0]["confidence"], "high")

    def test_actual_headers_match_fixture_mitigations(self):
        manifest = json.loads((SAMPLES / "expected_findings.json").read_text())
        hash_file = SAMPLES / "build/sha256.json"
        if not hash_file.is_file():
            self.skipTest("No classroom build fingerprints are available. Run ./samples/build.sh.")
        hashed = json.loads(hash_file.read_text())
        tested = 0
        for item in manifest["samples"]:
            path = SAMPLES / item["file"]
            if not path.is_file():
                continue
            tested += 1
            with self.subTest(sample=item["id"]):
                result = inspect_binary(path)
                missing = {name for name, state in result["mitigations"].items() if state == "missing"}
                self.assertEqual(result["format"], item["format"])
                self.assertEqual(missing, set(item["expected_missing_mitigations"]))
                self.assertEqual(hashed[result["sha256"]], f"samples/{item['file']}")
        if not tested:
            self.skipTest("No built classroom fixtures are present.")

    def test_real_pe_dll_exports_are_detected(self):
        compiler = shutil.which("x86_64-w64-mingw32-gcc")
        if not compiler:
            self.skipTest("The MinGW cross-compiler is missing. Install gcc-mingw-w64-x86-64.")
        with TemporaryDirectory() as directory:
            source = Path(directory) / "fixture.c"
            output = Path(directory) / "fixture.dll"
            source.write_text("__declspec(dllexport) int classroom_value(void) { return 42; }\n")
            subprocess.run([compiler, "-shared", str(source), "-o", str(output)],
                           capture_output=True, text=True, check=True, timeout=30)
            result = inspect_binary(output)
        self.assertEqual(result["kind"], "DLL")
        self.assertIn("classroom_value", {item["name"] for item in result["exports"]})

    def test_rejects_false_signatures_and_truncated_headers(self):
        for payload in (b"MZ", b"\x7fELF", b"#!/bin/sh\n", b"MZ" + bytes(1024)):
            with self.subTest(payload=payload[:8]), self.assertRaises(BinaryValidationError):
                detect_format(payload)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "truncated.elf"
            path.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(9))
            with self.assertRaises(BinaryValidationError):
                inspect_binary(path)

    def test_rejects_empty_oversized_symlink_and_directory_inputs(self):
        with TemporaryDirectory() as directory:
            parent = Path(directory)
            empty = parent / "empty"
            empty.touch()
            oversized = parent / "oversized"
            with oversized.open("wb") as stream:
                stream.truncate(MAX_BINARY_BYTES + 1)
            link = parent / "linked"
            link.symlink_to(empty)
            for path in (empty, oversized, link, parent):
                with self.subTest(path=path.name), self.assertRaises(BinaryValidationError):
                    inspect_binary(path)
