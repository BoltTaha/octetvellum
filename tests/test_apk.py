import io
import struct
import zipfile
from pathlib import Path

import pytest

from engines.apk import ANDROID, NO_STRING, _source_evidence
from workflow import DemoError, _review_apk, analyze


ATTR_NAMESPACE = ANDROID[1:-1]


def chunk(kind, header, body):
    return struct.pack("<HHI", kind, 8 + len(header), 8 + len(header) + len(body)) + header + body


def apk_bytes(*, risky=True, utf8=True):
    """Construct a small archive with AOSP-format binary XML for parser tests."""
    strings = []

    def index(text):
        if text is None:
            return NO_STRING
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    nodes = []

    def start(tag, public=None, **attributes):
        def attribute(namespace, key, value):
            if isinstance(value, bool):
                return struct.pack("<IIIHBBI", index(namespace), index(key), NO_STRING, 8, 0, 0x12,
                                   NO_STRING if value else 0)
            if isinstance(value, int):
                return struct.pack("<IIIHBBI", index(namespace), index(key), NO_STRING, 8, 0, 0x10, value)
            return struct.pack("<IIIHBBI", index(namespace), index(key), index(value), 8, 0, 3, index(value))

        attr = [attribute(None, key, value) for key, value in (public or {}).items()]
        attr.extend(attribute(ATTR_NAMESPACE, key, value) for key, value in attributes.items())
        extension = struct.pack("<IIHHHHHH", NO_STRING, index(tag), 20, 20, len(attr), 0, 0, 0)
        nodes.append(chunk(0x102, struct.pack("<II", 1, NO_STRING), extension + b"".join(attr)))

    def end(name):
        nodes.append(chunk(0x103, struct.pack("<II", 1, NO_STRING), struct.pack("<II", NO_STRING, index(name))))

    start("manifest", {"package": "org.octetvellum.classroom"})
    start("uses-sdk", minSdkVersion=23, targetSdkVersion=33)
    end("uses-sdk")
    start("uses-permission", name="android.permission.INTERNET")
    end("uses-permission")
    start("application", debuggable=risky, allowBackup=risky, usesCleartextTraffic=risky)
    start("service", name=".ClassroomService", exported=risky)
    end("service")
    end("application")
    end("manifest")

    offsets = []
    payload = bytearray()
    for value in strings:
        offsets.append(len(payload))
        if utf8:
            encoded = value.encode()
            payload.extend(bytes((len(value), len(encoded))) + encoded + b"\x00")
        else:
            payload.extend(struct.pack("<H", len(value)) + value.encode("utf-16-le") + b"\x00\x00")
    payload.extend(b"\x00" * (-len(payload) % 4))
    pool = chunk(1, struct.pack("<IIIII", len(strings), 0, 0x100 if utf8 else 0, 28 + 4 * len(strings), 0),
                 struct.pack(f"<{len(offsets)}I", *offsets) + payload)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as package:
        package.writestr("AndroidManifest.xml", chunk(3, b"", pool + b"".join(nodes)))
        package.writestr("classes.dex", b"")
        package.writestr("lib/arm64-v8a/libclassroom.so", b"")
    return archive.getvalue()


@pytest.mark.parametrize("utf8", [True, False])
def test_apk_manifest_and_observations(tmp_path, utf8):
    path = tmp_path / "classroom.apk"
    path.write_bytes(apk_bytes(utf8=utf8))
    result = analyze(path, demo_upload=True)
    assert result["metadata"]["package_name"] == "org.octetvellum.classroom"
    assert result["metadata"]["target_sdk"] == "33"
    assert result["evidence"]["permissions"] == ["android.permission.INTERNET"]
    assert result["evidence"]["components"][0]["name"] == ".ClassroomService"
    assert result["evidence"]["dex_entries"] == ["classes.dex"]
    assert result["evidence"]["native_abis"] == ["arm64-v8a"]
    assert {finding["rule_id"] for finding in result["findings"]} == {"APK001", "APK002", "APK003", "APK004"}


def test_corrected_apk_has_no_manifest_observations(tmp_path):
    path = tmp_path / "corrected.apk"
    path.write_bytes(apk_bytes(risky=False))
    assert analyze(path, demo_upload=True)["findings"] == []
    with pytest.raises(DemoError, match="pinned Appium ApiDemos"):
        analyze(path, mode="ai", consent=True, demo_upload=True)


def test_apk_code_evidence_uses_reconstructed_line_numbers():
    package = "org.octetvellum.Classroom"
    classes = [{"name": package, "code": 'void run() {\n  requestPermissions(new String[]{"android.permission.CAMERA"}, 1);\n  // java.security.MessageDigest.getInstance("MD5");\n  java.security.MessageDigest.getInstance("SHA-1");\n}'}]
    components = [{"resolved_name": package}]
    references, findings = _source_evidence(classes, components)
    assert components[0]["source_class"] == package
    assert [(row["permission"], row["line"]) for row in references] == [("android.permission.CAMERA", 2)]
    assert references[0]["reference"] == "requestPermissions on the same line"
    assert [row["rule_id"] for row in findings] == ["APK005"]
    assert findings[0]["evidence"][0]["line"] == 4


def test_webview_debug_rule_requires_android_class_and_explicit_true():
    source = "\n".join([
        "import android.webkit.WebView;",
        "WebView.setWebContentsDebuggingEnabled(true);",
        "WebView.setWebContentsDebuggingEnabled(false);",
        "WebView.setWebContentsDebuggingEnabled(flag);",
        "// WebView.setWebContentsDebuggingEnabled(true);",
    ])
    _, findings = _source_evidence([
        {"name": "fixture.Browser", "code": source},
        {"name": "fixture.Fake", "code": "WebView.setWebContentsDebuggingEnabled(true);"},
    ], [])
    assert [(row["rule_id"], row["target"], row["confidence"]) for row in findings] == [
        ("APK006", "fixture.Browser:2", "medium"),
    ]


def test_android_ai_rejects_unmatched_claim_and_keeps_verified_evidence(tmp_path, monkeypatch):
    path = tmp_path / "classroom.apk"
    path.write_bytes(apk_bytes())
    result = analyze(path)
    local = result["findings"][0]
    matching = {"rule_id": local["rule_id"], "evidence_ids": [local["evidence"][0]["id"]], "rationale": "Review the declaration."}
    unmatched = dict(matching, rule_id="APK005")

    def review(path, job, evidence, **options):
        assert options["android_rules"]
        assert path.parent == job
        assert "observations" in evidence and "classes" not in evidence
        return [matching, unmatched], {"version": "test"}

    monkeypatch.setattr("workflow.investigate", review)
    reviewed = _review_apk(path.read_bytes(), result, lambda *_: None, None)
    assert reviewed["accepted_ai_findings"][0]["evidence"] == local["evidence"]
    assert len(reviewed["rejected_findings"]) == 1


def test_demo_rejects_legacy_extensions_and_renamed_elf(tmp_path):
    for extension in (".elf", ".dll", ".php"):
        with pytest.raises(DemoError, match=r"Windows \.exe or Android \.apk"):
            analyze(tmp_path / f"sample{extension}", demo_upload=True)
    path = tmp_path / "renamed.exe"
    fixture = Path(__file__).resolve().parents[1] / "samples/bin/vulnerable.elf"
    if not fixture.is_file():
        pytest.skip("Build the ELF fixture to verify content-based rejection.")
    path.write_bytes(fixture.read_bytes())
    with pytest.raises(DemoError, match="Windows PE executable"):
        analyze(path, demo_upload=True)


def test_plain_zip_cannot_be_uploaded_as_apk(tmp_path):
    path = tmp_path / "nomanifest.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("readme.txt", "ordinary ZIP file")
    with pytest.raises(DemoError, match="exactly one AndroidManifest.xml"):
        analyze(path, demo_upload=True)
