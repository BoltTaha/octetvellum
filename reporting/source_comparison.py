"""Compare a saved Eventora APK scan with a pinned GitHub source snapshot."""

import hashlib
import io
import re
from pathlib import Path
from zipfile import BadZipFile, ZipFile


def compare_eventora(reference: dict, result: dict, apk: bytes | None = None) -> dict:
    metadata = result.get("metadata", {})
    package = metadata.get("package_name")
    if result.get("analysis_kind") != "apk" or package != reference["application_id"]:
        raise ValueError("Select an Eventora APK scan with the expected Android application ID.")
    evidence = result.get("evidence", {})
    rows = [{"Check": "Android application ID", "GitHub source": reference["application_id"],
             "APK evidence": package, "Result": "Exact match"}]

    permissions = set(evidence.get("permissions", []))
    declared = set(reference["permissions"])
    for name in sorted(declared):
        found = name in permissions
        rows.append({"Check": "Manifest permission", "GitHub source": name,
                     "APK evidence": name if found else "Absent from built manifest",
                     "Result": "Exact match" if found else "Different"})
    additional = sorted(permissions - declared)
    if additional:
        rows.append({"Check": "Additional built-manifest permissions", "GitHub source": "Outside the checked source manifest",
                     "APK evidence": ", ".join(additional), "Result": "Build difference"})

    components = {(item.get("type"), item.get("resolved_name")): item for item in evidence.get("components", [])}
    for item in reference["components"]:
        name, kind = item["name"], item["type"]
        found = components.get((kind, name))
        rows.append({"Check": f"Manifest {kind}", "GitHub source": f'{name} · exported={item["exported"]}',
                     "APK evidence": f'{name} · exported={found.get("exported")}' if found else "Absent from built manifest",
                     "Result": "Exact match" if found and found.get("exported") == item["exported"] else "Different"})

    class_name = f"{package}.MainActivity"
    activity = next((item["code"] for item in evidence.get("classes", [])
                     if item.get("name") == class_name and item.get("code")), "")
    superclass = re.search(r"\bclass\s+MainActivity\s+extends\s+([\w.$]+)", activity)
    rows.append({"Check": "Android launcher class", "GitHub source": "Kotlin MainActivity extends FlutterActivity",
                 "APK evidence": (f"{class_name} extends {superclass[1]}" if superclass else class_name)
                 if activity else "No MainActivity body in saved JADX output",
                 "Result": ("Class and superclass match" if superclass and superclass[1] in {
                     "FlutterActivity", "io.flutter.embedding.android.FlutterActivity"
                 } else "Class recovered, superclass unverified") if activity else "Recovery unavailable"})

    archive_note = "Supply the original APK bytes to verify assets and native libraries against this scan."
    if apk is not None:
        try:
            rows.extend(_compare_archive(reference, metadata, apk))
        except (BadZipFile, OSError, RuntimeError, ValueError) as exc:
            archive_note = str(exc)
        else:
            archive_note = "APK bytes verified against the saved scan SHA-256."
    coverage = evidence.get("code_coverage") or {}
    return {"rows": rows, "activity_code": activity, "archive_note": archive_note,
            "recovered_classes": len(evidence.get("classes", [])), "total_classes": coverage.get("total"),
            "apk_sha256": metadata.get("sha256")}


def _compare_archive(reference: dict, metadata: dict, apk: bytes) -> list[dict]:
    if hashlib.sha256(apk).hexdigest() != metadata.get("sha256"):
        raise ValueError("The APK SHA-256 differs from the selected scan. Select the matching scan or APK.")
    rows = []
    with ZipFile(io.BytesIO(apk)) as archive:
        for path, expected in reference["assets"].items():
            member = f"assets/flutter_assets/{path}"
            try:
                info = archive.getinfo(member)
            except KeyError:
                observed, verdict = "Asset absent from APK", "Different"
            else:
                if info.file_size > 8 * 1024 * 1024:
                    observed, verdict = "Asset exceeds the comparison size limit", "Not checked"
                else:
                    digest = hashlib.sha1(f"blob {info.file_size}\0".encode(), usedforsecurity=False)
                    with archive.open(info) as stream:
                        while chunk := stream.read(65536):
                            digest.update(chunk)
                    observed = f"{member} · {digest.hexdigest()[:12]}"
                    verdict = "Byte-for-byte match" if digest.hexdigest() == expected else "Different"
            rows.append({"Check": f"Flutter asset · {Path(path).name}", "GitHub source": f"{path} · {expected[:12]}",
                         "APK evidence": observed, "Result": verdict})
        native = sorted(name for name in archive.namelist() if re.fullmatch(r"lib/[^/]+/libapp\.so", name))
    rows.append({"Check": "Dart application code", "GitHub source": f'{reference["dart_files"]} Dart files under lib/',
                 "APK evidence": ", ".join(native) if native else "No libapp.so entries observed",
                 "Result": "Outside the JADX comparison scope"})
    return rows
