"""Summarize rule coverage and locate evidence in a saved scan."""

import re
from collections import Counter

from engines.apk import APK_RULES
from security.redaction import redact_text
from security.rules import RULES, UNSUPPORTED, _call_name


ANDROID_CHECKS = dict(zip(APK_RULES, (
    "Application debugging", "Cleartext traffic", "Backups", "Exported components",
    "Deprecated digest", "WebView debugging",
), strict=True))
MANIFEST_ATTRIBUTES = {"APK001": "debuggable", "APK002": "usesCleartextTraffic", "APK003": "allowBackup"}
COVERAGE_NOTE = "Counts reflect findings in this run. Coverage describes saved evidence and may be limited by static recovery."


def rule_coverage(result: dict) -> list[dict]:
    evidence = result.get("evidence", {})
    metadata = result.get("metadata", {})
    counts = Counter(finding.get("rule_id") for finding in result.get("findings", [])
                     if finding.get("classification") != UNSUPPORTED)
    if result.get("analysis_kind") == "apk":
        titles = ANDROID_CHECKS
        scope = _android_scope(evidence, metadata)
    elif result.get("analysis_kind") == "binary":
        titles = {rule: definition[0] for rule, definition in RULES.items()}
        scope = _binary_scope(evidence, metadata)
    else:
        return []
    return [{"Rule": rule, "Check": title, "Coverage": scope[rule][0],
             "Evidence available": scope[rule][1], "Findings": counts[rule]} for rule, title in titles.items()]


def _android_scope(evidence: dict, metadata: dict) -> dict:
    settings = evidence.get("settings", {})
    scope = {}
    for rule, attribute in MANIFEST_ATTRIBUTES.items():
        if attribute in settings:
            value = settings[attribute]
            scope[rule] = ("Manifest checked", f"{attribute} = {value}" if value is not None
                           else f"No explicit {attribute} declaration")
        else:
            scope[rule] = ("Evidence unavailable", f"No saved evidence for {attribute}")
    target_sdk = str(metadata.get("target_sdk") or "")
    if settings.get("networkSecurityConfig"):
        scope["APK002"] = ("Outside rule scope", "A network security configuration is declared. Review it separately.")
    elif re.fullmatch(r"[0-9]{1,5}", target_sdk) and int(target_sdk) >= 38:
        scope["APK002"] = ("Outside rule scope", f"Target SDK {target_sdk} is outside this rule's range.")
    scope["APK004"] = ("Manifest checked", f"{len(evidence['components'])} saved component declarations") if "components" in evidence else (
        "Evidence unavailable", "No saved manifest component inventory")
    classes = sum(bool(row.get("code")) for row in evidence.get("classes", []))
    coverage = evidence.get("code_coverage") or {}
    code_status = ("Recovered code checked", f"{classes:,} recovered classes") if classes else (
        "Evidence unavailable", "No saved Java-like code")
    if classes and (coverage.get("omitted") or coverage.get("errors") or any(
        "code observations" in note for note in evidence.get("limitations", [])
    )):
        code_status = ("Partial evidence", f"{classes:,} recovered classes. The scan recorded recovery or output limits.")
    scope["APK005"] = scope["APK006"] = code_status
    return scope


def _binary_scope(evidence: dict, metadata: dict) -> dict:
    functions = evidence.get("functions", [])
    calls = sum(len(fn.get("calls", [])) for fn in functions)
    entries = {fn.get("entry") for fn in functions if fn.get("entry")}
    linked_strings = sum(any(ref.get("entry") in entries and ref.get("from") for ref in item.get("references", []))
                         for item in evidence.get("strings", []))
    if functions:
        call_scope = ("Recovered code checked" if calls else "Limited evidence",
                      f"{len(functions):,} saved functions and {calls:,} call records")
        string_scope = ("Recovered code checked", f"{linked_strings:,} string entries with code references") if linked_strings else (
            "Limited evidence", "No saved strings with code references")
        credential_scope = string_scope if not linked_strings else (
            "Recovered code checked" if calls else "Limited evidence",
            f"{linked_strings:,} linked strings and {calls:,} call records")
    else:
        call_scope = string_scope = credential_scope = ("Evidence unavailable", "No saved function evidence")
    limitations = "\n".join(evidence.get("limitations", [])).lower()
    function_limit = any(note in limitations for note in ("function export capped", "auto-analysis timed out"))
    call_limit = function_limit or any(note in limitations for note in ("outgoing references capped", "disassembly truncated"))
    string_limit = function_limit or any(note in limitations for note in ("string export capped", "string references capped", "ascii scan"))
    memory_limit = call_limit or (bool(functions) and any(not fn.get("pseudocode") for fn in functions))
    memory_scope = _scope_with_limit(call_scope, memory_limit)
    call_scope = _scope_with_limit(call_scope, call_limit)
    string_scope = _scope_with_limit(string_scope, string_limit)
    credential_scope = _scope_with_limit(credential_scope, string_limit or call_limit)

    states = metadata.get("mitigations", {})
    architecture = metadata.get("architecture")
    applicable = {name: value for name, value in states.items() if not (
        name == "safe_seh" and architecture and architecture != "x86"
        or name == "high_entropy_va" and architecture == "x86"
    )}
    known = sum(state in {"present", "missing"} for state in applicable.values())
    mitigation_scope = ("File settings checked" if known == len(applicable) else "Partial evidence",
                        f"{known} of {len(applicable)} recorded protection indicators resolved") if known else (
        "Evidence unavailable", "No protection indicators could be resolved")
    if metadata.get("format") == "PE":
        sections = [section for section in metadata.get("sections", []) if section.get("size")]
        checked = sum(isinstance(section.get("flags"), str) for section in sections)
        section_scope = ("File settings checked" if checked == len(sections) else "Partial evidence",
                         f"Flags saved for {checked} of {len(sections)} nonempty PE sections") if checked else (
            "Evidence unavailable", "No saved flags for nonempty PE sections")
    else:
        section_scope = ("Outside rule scope", "This rule checks Windows PE section flags")
    return {"R001": credential_scope, "R002": memory_scope, "R003": call_scope, "R004": call_scope,
            "R005": mitigation_scope, "R006": string_scope, "R007": section_scope}


def _scope_with_limit(scope: tuple[str, str], limited: bool) -> tuple[str, str]:
    if limited and scope[0] == "Recovered code checked":
        return "Partial evidence", scope[1]
    return scope


def finding_excerpt(result: dict, finding: dict) -> tuple[str, str, str] | None:
    """Return a provenance label, one short line, and its display language."""
    if finding.get("classification") == UNSUPPORTED:
        return None
    evidence = result.get("evidence", {})
    rows = [row for row in finding.get("evidence", []) if isinstance(row, dict)]
    for row in rows:
        if row.get("kind") == "Reconstructed Java" and isinstance(row.get("line"), int) and row.get("detail"):
            return _excerpt(f"Recovered Java · {row.get('source_class', '')}, line {row['line']}", row["detail"], "java")
        if row.get("kind") in {"mitigation", "section"} and row.get("detail"):
            return _excerpt("File metadata", row["detail"], "text")
    rule = finding.get("rule_id")
    if rule in MANIFEST_ATTRIBUTES:
        attr = MANIFEST_ATTRIBUTES[rule]
        if evidence.get("settings", {}).get(attr) == "true":
            return _excerpt("Checked manifest attribute", f'android:{attr}="true"', "xml")
    if rule == "APK004":
        component = rows[0].get("component") if rows else None
        if component and any(item.get("resolved_name") == component and item.get("exported") == "true"
                             for item in evidence.get("components", [])):
            return _excerpt("Checked manifest attribute", 'android:exported="true"', "xml")
    return _binary_excerpt(evidence.get("functions", []), rows)


def _binary_excerpt(functions: list, rows: list) -> tuple[str, str, str] | None:
    for row in rows:
        kind = row.get("kind")
        parts = str(row.get("id", "")).split(":")
        if kind not in {"call", "string reference"} or len(parts) < 3:
            continue
        site = parts[2]
        function = next((fn for fn in functions if fn.get("entry") == row.get("function")), None)
        if not function:
            continue
        instruction = next((item for item in function.get("instructions", []) if item.get("address") == site), None)
        if not instruction or not instruction.get("text"):
            continue
        name = function.get("name") or function["entry"]
        if kind == "call" and (line := _unique_call_line(function, site)):
            return _excerpt(f"Recovered C-like code · {name} · call at {site}", line, "c")
        return _excerpt(f"Disassembly · {name} · address {site}", instruction["text"], "asm")
    return None


def _unique_call_line(function: dict, site: str) -> str | None:
    calls = function.get("calls", [])
    call = next((call for call in calls if call.get("site") == site), {})
    name = _call_name(call.get("name"))
    if not name or sum(_call_name(call.get("name")) == name for call in calls) != 1:
        return None
    pattern = re.compile(rf"(?<![\w.])_*{re.escape(name)}\s*\(", re.I)
    code = function.get("pseudocode") or ""
    non_code = re.compile(r'''"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|//[^\n]*|/\*[\s\S]*?\*/''')
    masked = non_code.sub(lambda match: re.sub(r"[^\n]", " ", match[0]), code)
    matches = [line.strip() for line, visible in zip(code.splitlines(), masked.splitlines()) if pattern.search(visible)]
    if len(matches) == 1 and matches[0].endswith(";"):
        return matches[0]
    return None


def _excerpt(label: str, line: str, language: str) -> tuple[str, str, str]:
    line = " ".join(redact_text(line).split())
    return label, (line[:97] + "..." if len(line) > 100 else line), language
