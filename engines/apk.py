"""Read bounded Android manifests and report security-relevant declarations."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import struct
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter
from functools import lru_cache

from engines.jadx_engine import JADX_VERSION, decompile_apk
from engines.process import ProcessCancelled, ProcessError
from security import redact_analysis
from security.apk_code_checks import CODE_CHECKS, inspect_recovered_code
from security.risk_assessment import risk_score

ANDROID = "{http://schemas.android.com/apk/res/android}"
NO_STRING = 0xFFFFFFFF
MAX_APK_SIZE = 64 * 1024 * 1024
MAX_MANIFEST_SIZE = 2 * 1024 * 1024
MAX_DECODED_TEXT = 4 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 20_000
MAX_ELEMENTS = 4096
COMPONENT_TYPES = {"activity", "activity-alias", "service", "receiver", "provider"}
PERMISSION_LITERAL = re.compile(r'"(android\.permission\.[A-Z0-9_]+)"|\b(?:android\.)?Manifest\.permission\.([A-Z0-9_]+)\b')
PERMISSION_CALL = re.compile(r"\b(requestPermissions|checkSelfPermission|checkCallingPermission|enforceCallingPermission)\s*\(")
DIGEST_CALL = re.compile(r'\bjava\.security\.MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"', re.I)
WEBVIEW_DEBUG_CALL = re.compile(r"\s*(android\.webkit\.)?WebView\.setWebContentsDebuggingEnabled\(\s*true\s*\)\s*;\s*")
WEBVIEW_IMPORT = re.compile(r"^\s*import android\.webkit\.WebView;\s*$", re.MULTILINE)
CODE_RULES = ("APK005", "APK006", *CODE_CHECKS)
APK_RULES = ("APK001", "APK002", "APK003", "APK004", *CODE_RULES)
MAX_CODE_FINDINGS_PER_RULE = 8


class ApkError(ValueError):
    """The package or manifest could not be inspected safely."""


def read_apk(path):
    """Read a bounded regular APK file safely, even if it changes during the read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            snapshot = os.fstat(stream.fileno())
            if not stat.S_ISREG(snapshot.st_mode):
                raise ApkError("A regular APK file is required.")
            if not 0 < snapshot.st_size <= MAX_APK_SIZE:
                raise ApkError(f"The APK must be nonempty and at most {MAX_APK_SIZE // (1024 ** 2)} MiB.")
            data = stream.read(MAX_APK_SIZE + 1)
    except OSError as exc:
        raise ApkError(f"Could not read the APK ({exc.strerror}).") from exc
    if len(data) != snapshot.st_size:
        raise ApkError("The APK changed size while it was being read.")
    return data


def _string_pool(chunk: memoryview, header_size: int):
    count, styles, flags, start, styles_start = struct.unpack_from("<IIIII", chunk, 8)
    end = styles_start or len(chunk)
    if header_size < 28 or not header_size + 4 * (count + styles) <= start <= end <= len(chunk):
        raise ApkError("Invalid Android manifest string pool.")
    utf8 = bool(flags & 0x100)

    def length(offset: int, width: int) -> tuple[int, int]:
        if offset + width > end:
            raise ApkError("Truncated Android manifest string length.")
        value = int.from_bytes(chunk[offset:offset + width], "little")
        offset += width
        flag = 1 << (8 * width - 1)
        if value & flag:
            if offset + width > end:
                raise ApkError("Truncated Android manifest string length.")
            value = ((value & (flag - 1)) << (7 if utf8 else 16)) | int.from_bytes(chunk[offset:offset + width], "little")
            offset += width
        return value, offset

    @lru_cache(maxsize=4096)
    def get(index: int) -> str:
        if index == NO_STRING:
            return ""
        if index >= count:
            raise ApkError("Invalid Android manifest string reference.")
        offset = start + struct.unpack_from("<I", chunk, header_size + index * 4)[0]
        if utf8:
            _, offset = length(offset, 1)
            size, offset = length(offset, 1)
        else:
            chars, offset = length(offset, 2)
            size = chars * 2
        width = 1 if utf8 else 2
        stop = offset + size
        if stop + width > end or chunk[stop:stop + width] != b"\x00" * width:
            raise ApkError("Invalid Android manifest string boundary.")
        return bytes(chunk[offset:stop]).decode("utf-8" if utf8 else "utf-16-le")

    return get


def _manifest_element(chunk: memoryview, header_size: int, string) -> ET.Element:
    ns, name, start, attr_size, count = struct.unpack_from("<IIHHH", chunk, header_size)
    start += header_size
    if start < header_size + 20 or attr_size < 20 or start + attr_size * count > len(chunk):
        raise ApkError("Invalid Android manifest attribute table.")
    if count > 256:
        raise ApkError("The Android manifest exceeds the supported attributes per element.")
    namespace = string(ns)
    element = ET.Element(f"{{{namespace}}}{string(name)}" if namespace else string(name))
    for index in range(count):
        ns, key, raw, size, _, kind, value = struct.unpack_from("<IIIHBBI", chunk, start + attr_size * index)
        if size < 8:
            raise ApkError("Invalid Android manifest typed attribute.")
        if raw != NO_STRING or kind == 3:
            parsed = string(raw if raw != NO_STRING else value)
        elif kind == 0x12:
            parsed = "true" if value else "false"
        elif kind in (0x10, 0x11):
            parsed = str(value)
        else:
            parsed = "@unresolved"
        namespace = string(ns)
        attribute = f"{{{namespace}}}{string(key)}" if namespace else string(key)
        if attribute in element.attrib:
            raise ApkError("Duplicate Android manifest attribute.")
        element.set(attribute, parsed)
    return element


def _read_manifest(raw: bytes) -> ET.Element:
    data = memoryview(raw)
    root = None
    parents = []
    resolve_string = None
    decoded_text = 0
    element_count = 0

    def string(index: int) -> str:
        nonlocal decoded_text
        value = resolve_string(index)
        decoded_text += len(value)
        if decoded_text > MAX_DECODED_TEXT:
            raise ApkError("The Android manifest exceeds the supported decoded text size.")
        return value

    try:
        kind, offset, size = struct.unpack_from("<HHI", data)
        if kind != 3 or not 8 <= offset < size == len(data):
            raise ApkError("Expected a compiled Android binary XML manifest.")
        while offset < size:
            kind, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
            if not 8 <= header_size <= chunk_size <= size - offset:
                raise ApkError("Invalid Android manifest chunk boundary.")
            chunk = data[offset:offset + chunk_size]
            if kind == 1 and resolve_string is None and root is None:
                resolve_string = _string_pool(chunk, header_size)
            elif kind in (0x102, 0x103):
                if resolve_string is None or header_size < 16:
                    raise ApkError("Invalid Android manifest XML node.")
                if kind == 0x102:
                    element_count += 1
                    if element_count > MAX_ELEMENTS or len(parents) >= 64:
                        raise ApkError("The Android manifest exceeds the supported XML complexity.")
                    element = _manifest_element(chunk, header_size, string)
                    if parents:
                        parents[-1].append(element)
                    elif root is None:
                        root = element
                    else:
                        raise ApkError("The Android manifest has multiple root elements.")
                    parents.append(element)
                else:
                    ns, name = struct.unpack_from("<II", chunk, header_size)
                    namespace = string(ns)
                    tag = f"{{{namespace}}}{string(name)}" if namespace else string(name)
                    if not parents or parents[-1].tag != tag:
                        raise ApkError("Unbalanced Android manifest XML nodes.")
                    parents.pop()
            offset += chunk_size
    except (struct.error, UnicodeError) as exc:
        raise ApkError("Malformed Android binary XML manifest.") from exc
    if parents or root is None or root.tag != "manifest" or not root.get("package"):
        raise ApkError("The APK does not declare a valid Android manifest package.")
    return root


def _open_package(raw: bytes) -> tuple[ET.Element, list[str], list[str]]:
    if not raw.startswith(b"PK\x03\x04"):
        raise ApkError("An APK must begin with a ZIP file header.")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as apk:
            entries = apk.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                raise ApkError("The APK exceeds the supported archive entry count.")
            manifests = [item for item in entries if item.filename == "AndroidManifest.xml"]
            if len(manifests) != 1:
                raise ApkError("An APK must contain exactly one AndroidManifest.xml.")
            manifest = manifests[0]
            if manifest.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ApkError("The Android manifest uses an unsupported APK compression method.")
            if not 0 < manifest.file_size <= MAX_MANIFEST_SIZE:
                raise ApkError("The Android manifest must be nonempty and at most 2 MiB expanded.")
            with apk.open(manifest) as stream:
                content = stream.read(MAX_MANIFEST_SIZE + 1)
            if len(content) != manifest.file_size:
                raise ApkError("The Android manifest size does not match the package entry.")
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, zlib.error) as exc:
        raise ApkError("The APK archive or its manifest cannot be read.") from exc
    dex = [item.filename for item in entries if re.fullmatch(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex", item.filename)]
    if len(dex) != len(set(dex)):
        raise ApkError("The APK contains duplicate DEX entries.")
    abis = sorted({item.filename.split("/")[1] for item in entries if re.fullmatch(r"lib/[A-Za-z0-9_-]+/[^/]+\.so", item.filename)})
    return _read_manifest(content), sorted(dex), abis


def _finding(rule, title, severity, cwe, location, detail, remediation):
    evidence_id = "apk:" + hashlib.sha256(f"{rule}:{location}".encode()).hexdigest()[:24]
    return {
        "rule_id": rule, "title": title, "severity": severity, "cwe": cwe, "confidence": "high",
        "evidence_strength": "strong", "classification": "Manifest observation", "source": "Local rule",
        "target": location, "explanation": detail, "remediation": remediation,
        "limitations": "The finding describes a manifest declaration. It does not establish runtime behavior.",
        "risk_score": risk_score(severity, "high", "strong", severity),
        "evidence": [{"kind": "Android manifest", "detail": detail, "id": evidence_id, "location": location}],
    }


def _source_evidence(classes, components, *, sensitive_values=None):
    references = []
    findings = []
    counts = Counter()
    class_names = {row["name"] for row in classes}
    for component in components:
        if component["resolved_name"] in class_names:
            component["source_class"] = component["resolved_name"]

    def add(rule, title, severity, cwe, detail, remediation, row, number, lines, confidence="medium", related=None):
        if counts[rule] >= MAX_CODE_FINDINGS_PER_RULE:
            return
        finding = _finding(rule, title, severity, cwe, f"{row['name']}:{number}", detail, remediation)
        strength = "moderate" if confidence == "low" else "strong"
        finding.update(
            classification="Code observation", confidence=confidence, evidence_strength=strength,
            limitations="Recovered code shows a static signal. Its build conditions, data origin and runtime reachability require review.",
            risk_score=risk_score(severity, confidence, strength, severity),
        )
        finding["evidence"][0].update(kind="Reconstructed Java", source_class=row["name"], line=number,
                                      detail=lines[number - 1].strip()[:360])
        if related is not None:
            finding["evidence"].append({
                "kind": "Reconstructed Java", "source_class": row["name"], "line": related,
                "detail": "A remote URL is supplied to this WebView in the same block.",
            })
        findings.append(finding)
        counts[rule] += 1

    for row in classes:
        code = row["code"]
        matched, redacted_code, secrets = inspect_recovered_code(code)
        row["code"] = redacted_code
        if sensitive_values is not None:
            sensitive_values.update(secrets)
        displayed = redacted_code.splitlines()
        webview_imported = bool(WEBVIEW_IMPORT.search(code))
        for number, line in enumerate(code.splitlines(), 1):
            if line.lstrip().startswith(("//", "/*", "*")):
                continue
            api = PERMISSION_CALL.search(line)
            for permission in sorted({first or f"android.permission.{second}" for first, second in PERMISSION_LITERAL.findall(line)}):
                if len(references) < 300:
                    references.append({"permission": permission, "class": row["name"], "line": number,
                                       "reference": f"{api[1]} on the same line" if api else "Literal or constant",
                                       "snippet": displayed[number - 1].strip()[:360]})
            webview = WEBVIEW_DEBUG_CALL.fullmatch(line)
            if webview and (webview[1] or webview_imported):
                add("APK006", "WebView debugging enabled in recovered code", "low", "CWE-489",
                    "A recovered line explicitly enables debugging for the app's embedded browser.",
                    "Remove the call from release builds or restrict it to debug-only code.",
                    row, number, displayed)
            elif call := DIGEST_CALL.search(line):
                add("APK005", "Deprecated digest referenced", "low", "CWE-327",
                    f"Recovered code references MessageDigest.getInstance with {call[1]}.",
                    "If the digest protects security-sensitive data, migrate to an appropriate modern primitive.",
                    row, number, displayed)
        for match in matched:
            rule = CODE_CHECKS[match.rule]
            add(match.rule, rule.title, "low", rule.cwe, rule.explanation, rule.remediation,
                row, match.line, displayed, confidence=rule.confidence, related=match.related_line)
    return references, findings


def analyze_apk(raw, filename, log, started=None, *, cancel=None) -> dict:
    started = time.monotonic() if started is None else started
    log("Manifest inspection", "Reading the compiled Android manifest without installing the APK.")
    manifest, dex, abis = _open_package(raw)
    app = manifest.find("application")
    sdk = manifest.find("uses-sdk")
    target_text = sdk.get(f"{ANDROID}targetSdkVersion") if sdk is not None else None
    target = int(target_text) if target_text and re.fullmatch(r"[0-9]{1,5}", target_text) else None
    permissions = sorted({element.get(f"{ANDROID}name") for element in manifest
                          if element.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m")
                          and element.get(f"{ANDROID}name")})
    settings = {key: app.get(f"{ANDROID}{key}") if app is not None else None
                for key in ("debuggable", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig")}
    components = []
    findings = []
    log("Manifest rules", "Checking declared package settings and exported components.")
    if settings["debuggable"] == "true":
        findings.append(_finding("APK001", "Debugging enabled", "medium", "CWE-489", "AndroidManifest.xml · application@debuggable",
                                 "The manifest explicitly enables application debugging.", "Disable debugging in release builds."))
    if settings["usesCleartextTraffic"] == "true" and not settings["networkSecurityConfig"] and (target is None or target < 38):
        findings.append(_finding("APK002", "Cleartext traffic enabled in manifest", "medium", "CWE-319",
                                 "AndroidManifest.xml · application@usesCleartextTraffic",
                                 "The application declares support for cleartext traffic. No network traffic was observed.",
                                 "Use HTTPS and configure an Android Network Security Configuration."))
    if settings["allowBackup"] == "true":
        findings.append(_finding("APK003", "Backup enabled in manifest", "low", None, "AndroidManifest.xml · application@allowBackup",
                                 "The application explicitly allows Android backup. The data covered depends on platform and backup rules.",
                                 "Review backup rules and exclude sensitive data."))
    if app is not None:
        for item in app:
            if item.tag not in COMPONENT_TYPES:
                continue
            name = item.get(f"{ANDROID}name", "Unnamed component")
            exported = item.get(f"{ANDROID}exported")
            permission = item.get(f"{ANDROID}permission", app.get(f"{ANDROID}permission"))
            package = manifest.get("package")
            resolved = package + name if name.startswith(".") else f"{package}.{name}" if "." not in name else name
            components.append({"type": item.tag, "name": name, "resolved_name": resolved, "exported": exported, "permission": permission})
            launcher = any(category.get(f"{ANDROID}name") == "android.intent.category.LAUNCHER"
                           for category in item.findall("intent-filter/category"))
            provider_protected = item.tag == "provider" and any(item.get(f"{ANDROID}{key}") for key in ("readPermission", "writePermission"))
            if exported == "true" and not permission and not launcher and not provider_protected:
                finding = _finding("APK004", "Exported component without a declared permission", "low", None,
                                   f"AndroidManifest.xml · {item.tag} {name}",
                                   "The component is explicitly exported and lacks a component or application permission declaration.",
                                   "Review the component's intended callers and add access controls where required.")
                finding["evidence"][0]["component"] = resolved
                findings.append(finding)
    limitations = [
        "Manifest permissions record declarations. Code references are static and cannot establish runtime permission grants, actual use or reachability.",
        "Java-like output is reconstructed from DEX. Obfuscation, decompiler errors, bundled native code and dynamic code can limit coverage.",
    ]
    classes, coverage = [], None
    if dex:
        log("Android decompilation", "Recovering Java-like code from DEX in the isolated JADX worker.")
        try:
            classes, coverage = decompile_apk(raw, dex, manifest.get("package"),
                                             (row["resolved_name"] for row in components), cancel=cancel)
        except ProcessCancelled:
            raise
        except ProcessError as error:
            limitations.append(f"Android code unavailable. {error}")
        except (OSError, RuntimeError, zipfile.BadZipFile, ValueError, zlib.error):
            limitations.append("Android code unavailable. The DEX archive or worker output could not be read safely.")
    else:
        limitations.append("No standard DEX entries were present.")
    log("Android code evidence", "Checking permission literals and selected security-relevant code references.")
    sensitive_values = set()
    references, code_findings = _source_evidence(classes, components, sensitive_values=sensitive_values)
    recovered_names = {row["name"] for row in classes}
    for finding in findings:
        anchor = finding["evidence"][0]
        if anchor.get("component") in recovered_names:
            anchor["source_class"] = anchor["component"]
    findings.extend(code_findings)
    if coverage and (coverage["omitted"] or coverage["errors"]):
        limitations.append(f"JADX reported {coverage['total']} top-level classes, {coverage['omitted']} omitted classes and {coverage['errors']} decompiler errors.")
    if len(references) == 300:
        limitations.append("Android permission reference output is limited to 300 entries.")
    code_counts = Counter(finding["rule_id"] for finding in code_findings)
    if MAX_CODE_FINDINGS_PER_RULE in code_counts.values():
        limitations.append(f"Recovered code observations are limited to {MAX_CODE_FINDINGS_PER_RULE} examples per rule.")
    log("Report generation", f"Preparing the APK report with {len(findings)} observations.")
    return redact_analysis({
        "schema_version": 1, "analysis_kind": "apk", "mode": "local", "complete": bool(classes),
        "metadata": {"filename": filename, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                     "format": "APK", "package_name": manifest.get("package"), "target_sdk": target_text,
                     "min_sdk": sdk.get(f"{ANDROID}minSdkVersion") if sdk is not None else None},
        "tools": {"Android manifest reader": "Project code", **({"REA-pinned JADX engine": JADX_VERSION} if coverage else {})},
        "evidence": {"permissions": permissions, "components": components, "settings": settings,
                     "dex_entries": dex, "native_abis": abis, "limitations": limitations,
                     "classes": classes, "code_coverage": coverage, "permission_references": references,
                     "code_rules": list(CODE_RULES)},
        "findings": findings, "local_findings": findings, "rejected_findings": [],
        "methodology": "Offline compiled manifest and DEX analysis with bounded JADX code recovery and independent rules. The APK is never installed or executed.",
        "limitations": limitations, "elapsed_seconds": round(time.monotonic() - started, 3),
    }, sensitive_values=sensitive_values)
