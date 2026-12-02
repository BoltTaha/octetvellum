import json
import shutil
import subprocess
from io import BytesIO
from zipfile import ZipFile

import pytest

from reporting import make_json, make_pdf
from reporting.code_export import make_code_zip
from reporting.rule_evidence import finding_excerpt, rule_coverage
from test_apk import apk_bytes
from workflow import analyze



def test_recovered_zip_includes_every_saved_code_body_with_safe_paths():
    field, extension = "code", "java"
    result = {"analysis_kind": "apk", "limitations": ["Bounded recovery."], "evidence": {"classes": [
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
    report.write_bytes(make_pdf(analyze(sample)))

    text = subprocess.check_output(["pdftotext", str(report), "-"], text=True, timeout=10)
    overview = text.split("\f")[0]
    assert "Security overview" in overview and "Evidence checked" in overview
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


def test_json_keeps_apk_file_identity(tmp_path):
    apk = tmp_path / 'fixture.apk'
    apk.write_bytes(apk_bytes())
    result = analyze(apk)
    assert json.loads(make_json(result))['metadata']['sha256'] == result['metadata']['sha256']
