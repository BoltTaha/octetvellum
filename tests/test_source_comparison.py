import hashlib
import io
from zipfile import ZipFile

from reporting.source_comparison import compare_eventora


def test_comparison_separates_exact_matches_from_partial_code_recovery():
    asset = b"test asset bytes"
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("assets/flutter_assets/lib/assets/logo.png", asset)
        archive.writestr("lib/arm64-v8a/libapp.so", b"test native payload")
    apk = buffer.getvalue()

    component = {"type": "activity", "name": "example.eventora.MainActivity", "exported": "true"}
    reference = {"application_id": "example.eventora", "permissions": ["example.permission.SOURCE"],
                 "components": [component], "dart_files": 3,
                 "assets": {"lib/assets/logo.png": hashlib.sha1(
                     f"blob {len(asset)}\0".encode() + asset, usedforsecurity=False).hexdigest()}}
    recovered = "class MainActivity extends RenamedFlutterActivity {}"
    result = {"analysis_kind": "apk", "metadata": {"package_name": "example.eventora",
              "sha256": hashlib.sha256(apk).hexdigest()}, "evidence": {
                  "permissions": ["example.permission.SOURCE", "example.permission.ADDED"],
                  "components": [dict(component, resolved_name=component["name"])],
                  "classes": [{"name": component["name"], "code": recovered}],
                  "code_coverage": {"total": 10},
              }}

    report = compare_eventora(reference, result, apk)
    statuses = {row["Check"]: row["Result"] for row in report["rows"]}
    assert statuses == {
        "Android application ID": "Exact match",
        "Manifest permission": "Exact match",
        "Additional built-manifest permissions": "Build difference",
        "Manifest activity": "Exact match",
        "Android launcher class": "Class recovered, superclass unverified",
        "Flutter asset · logo.png": "Byte-for-byte match",
        "Dart application code": "Outside the JADX comparison scope",
    }
    assert report["activity_code"] == recovered
    assert (report["recovered_classes"], report["total_classes"]) == (1, 10)

    mismatch = compare_eventora(reference, result, b"different APK bytes")
    assert "differs" in mismatch["archive_note"]
    assert all(not row["Check"].startswith("Flutter asset") for row in mismatch["rows"])
