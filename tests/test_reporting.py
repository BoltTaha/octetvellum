import importlib.util
import json
import shutil
import subprocess
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from zipfile import ZipFile

import pytest

from reporting import make_json, make_pdf
from reporting.code_export import make_code_zip
from reporting.rule_evidence import finding_excerpt, rule_coverage
from test_apk import apk_bytes
from workflow import analyze

SAMPLE = Path(__file__).resolve().parents[1] / "samples/bin/vulnerable.elf"


@pytest.mark.parametrize(("kind", "key", "field", "extension"), [
    ("apk", "classes", "code", "java"), ("binary", "functions", "pseudocode", "c"),
])
def test_recovered_zip_includes_every_saved_code_body_with_safe_paths(kind, key, field, extension):
    result = {"analysis_kind": kind, "limitations": ["Bounded recovery."], "evidence": {key: [
        {"name": "../unsafe", field: 'const char *password = "classroom_secret";'},
        {"name": "without_code", field: None},
        {"name": "second", field: "recorded text"},
    ]}}
    with ZipFile(BytesIO(make_code_zip(result))) as archive:
        first, second = (f"recovered/{index:04d}.{extension}" for index in (1, 3))
        assert set(archive.namelist()) == {first, second, "index.json", "README.txt"}
        assert b"[redacted]" in archive.read(first)
        assert b"classroom_secret" not in archive.read(first)
        assert archive.read(second) == b"recorded text\n"
        index = json.loads(archive.read("index.json"))
        assert [entry["name"] for entry in index["entries"]] == ["../unsafe", "second"]
        assert index["limitations"] == result["limitations"]
    assert make_code_zip({}) is None


def test_apk_report_names_manifest_finding_and_explains_scope(tmp_path):
    pytest.importorskip("cairo")
    if not shutil.which("pdftotext"):
        pytest.skip("Install Poppler's pdftotext to inspect the generated PDF.")
    sample = tmp_path / "classroom.apk"
    sample.write_bytes(apk_bytes())
    report = tmp_path / "report.pdf"
    report.write_bytes(make_pdf(analyze(sample, demo_upload=True)))

    text = subprocess.check_output(["pdftotext", str(report), "-"], text=True, timeout=10)
    text = " ".join(text.split())
    for item in ("Where org.octetvellum.classroom.ClassroomService", "lets other apps call this component",
                 "android.permission.INTERNET", "Manifest exported value true", "Total class count unavailable",
                 "This run used no AI model", "Native architectures arm64-v8a", "Rule coverage",
                 'android:exported="true"'):
        assert item in text


def test_pdf_labels_codex_wording_and_preserves_rule_evidence(tmp_path):
    pytest.importorskip("cairo")
    if not shutil.which("pdftotext"):
        pytest.skip("Install Poppler's pdftotext to inspect the generated PDF.")
    finding = {"rule_id": "APK004", "title": "Exported component", "severity": "low", "confidence": "high",
               "plain_language": "Other apps can reach this service.", "explanation": "Manifest exported flag is true.",
               "evidence": [{"component": "fixture.Service", "location": "AndroidManifest.xml"}]}
    result = {"analysis_kind": "apk", "mode": "ai", "findings": [finding]}
    report = tmp_path / "report.pdf"
    report.write_bytes(make_pdf(result))
    text = " ".join(subprocess.check_output(["pdftotext", str(report), "-"], text=True, timeout=10).split())
    for item in ("Codex explanation Other apps can reach this service.", "Rule explanation Manifest exported flag is true.",
                 "Severity low", "Confidence high", "Evidence AndroidManifest.xml"):
        assert item in text


def test_exe_pdf_explains_what_was_recovered(tmp_path):
    pytest.importorskip("cairo")
    if not shutil.which("pdftotext"):
        pytest.skip("Install Poppler's pdftotext to inspect the generated PDF.")
    result = {"analysis_kind": "binary", "mode": "local", "metadata": {"format": "PE", "kind": "EXE"},
              "evidence": {"functions": [{"pseudocode": "int demo(void) { return 0; }"}, {"pseudocode": None}]}}
    report = tmp_path / "report.pdf"
    report.write_bytes(make_pdf(result))
    text = " ".join(subprocess.check_output(["pdftotext", str(report), "-"], text=True, timeout=10).split())
    for item in ("How this EXE was checked", "Ghidra identified 2 functions", "C-like code for 1 of them", "without running it"):
        assert item in text


def test_saved_exe_pdf_contains_the_exact_call_and_rule_coverage(tmp_path):
    pytest.importorskip("cairo")
    if not shutil.which("pdftotext"):
        pytest.skip("Install Poppler's pdftotext to inspect the generated PDF.")
    recorded = Path(__file__).resolve().parents[1] / "docs/demo/vulnerable-exe-assessment.json"
    result = json.loads(recorded.read_text())
    finding = next(row for row in result["findings"] if row["rule_id"] == "R002")
    label, line, language = finding_excerpt(result, finding)
    assert "copy_user_input" in label and "1400014c4" in label
    assert line == "strcpy(scratch,in_RCX);" and language == "c"
    assert finding_excerpt(result, dict(finding, classification="Unsupported AI claim")) is None

    report = tmp_path / "report.pdf"
    report.write_bytes(make_pdf(result))
    text = " ".join(subprocess.check_output(["pdftotext", str(report), "-"], text=True, timeout=10).split())
    for item in ("Rule coverage", "Partial evidence", "strcpy(scratch,in_RCX);", "1400014c4"):
        assert item in text


def test_apk_coverage_separates_manifest_checks_from_missing_recovered_code():
    result = {"analysis_kind": "apk", "evidence": {
        "settings": {"debuggable": "true", "allowBackup": None, "usesCleartextTraffic": None},
        "components": [],
    }}
    rows = {row["Rule"]: row for row in rule_coverage(result)}
    assert rows["APK001"]["Coverage"] == "Manifest checked"
    assert rows["APK005"]["Coverage"] == rows["APK006"]["Coverage"] == "Evidence unavailable"
    assert finding_excerpt(result, {"rule_id": "APK001"}) == (
        "Checked manifest attribute", 'android:debuggable="true"', "xml",
    )
    assert finding_excerpt(result, {"rule_id": "APK005", "evidence": [{
        "kind": "Reconstructed Java", "source_class": "Demo", "line": 9,
        "detail": 'java.security.MessageDigest.getInstance("SHA-1");',
    }]}) == ("Recovered Java · Demo, line 9", 'java.security.MessageDigest.getInstance("SHA-1");', "java")


class RealMetadataReportsTests(TestCase):
    def setUp(self):
        if not SAMPLE.is_file():
            self.skipTest("Build classroom fixtures with ./samples/build.sh elf.")
        self.result = analyze(SAMPLE, metadata_only=True)

    def test_report_json_contains_actual_fingerprint_and_limitations(self):
        document = json.loads(make_json(self.result))
        self.assertEqual(document["metadata"]["sha256"], self.result["metadata"]["sha256"])
        self.assertFalse(document["complete"])
        self.assertTrue(document["limitations"])

    def test_report_pdf_contains_actual_fingerprint_and_metadata_only_label(self):
        if importlib.util.find_spec("cairo") is None:
            self.skipTest("Pycairo is unavailable for this Python environment.")
        pdf = make_pdf(self.result)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
        if shutil.which("pdftotext"):
            with TemporaryDirectory() as directory:
                output = Path(directory) / "report.pdf"
                output.write_bytes(pdf)
                words = subprocess.check_output(["pdftotext", str(output), "-"], text=True, timeout=10)
            self.assertIn(self.result["metadata"]["sha256"], words)
            self.assertIn("Partial inspection.", words)
            self.assertIn("OctetVellum", words)
            self.assertIn("OCTETVELLUM / STATIC SECURITY ASSESSMENT", " ".join(words.split()))
            self.assertNotIn("REVERSAI / STATIC SECURITY ASSESSMENT", " ".join(words.split()))

    def test_previous_metadata_tool_label_exports_under_current_name(self):
        legacy = dict(self.result, tools={"ReversAI metadata reader": "Project code"})
        report = json.loads(make_json(legacy))
        self.assertEqual(report["tools"], {"OctetVellum metadata reader": "Project code"})
        self.assertEqual(report["metadata"], self.result["metadata"])
