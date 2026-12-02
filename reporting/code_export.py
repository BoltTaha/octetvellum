"""Package the recovered, redacted code from a saved analysis as text files."""

import io
import json
from zipfile import ZIP_DEFLATED, ZipFile

from security import redact_analysis


def make_code_zip(result: dict) -> bytes | None:
    classes = result.get("evidence", {}).get("classes", [])
    if not any(row.get("code") for row in classes):
        return None

    result = redact_analysis(result)
    rows = result["evidence"]["classes"]
    metadata = result.get("metadata", {})
    notes = {
        "filename": metadata.get("filename"),
        "sha256": metadata.get("sha256"),
        "recovery_engine": "JADX",
        "coverage": result["evidence"].get("code_coverage"),
        "limitations": result.get("limitations", []),
        "entries": [],
    }
    output = io.BytesIO()
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for index, row in enumerate(rows, 1):
            if not (code := row.get("code")):
                continue
            path = f"recovered/{index:04d}.java"
            archive.writestr(path, code.rstrip() + "\n")
            notes["entries"].append({"file": path, "name": row.get("name")})
        archive.writestr("index.json", json.dumps(notes, ensure_ascii=False, indent=2) + "\n")
        archive.writestr("README.txt", "Reconstructed code for review. The ZIP contains every saved code body.\n"
                         "The decompiler may omit or truncate bodies. The saved scan may redact secrets.\n"
                         "The original source and build project are unavailable here. See index.json for names and limits.\n")
    return output.getvalue()
