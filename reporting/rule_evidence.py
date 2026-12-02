"""Summarize rule coverage and locate evidence in a saved scan."""

import re
from collections import Counter

from engines.apk import CODE_RULES
from security.apk_code_checks import CODE_CHECKS
from security.redaction import redact_text


ANDROID_CHECKS = {
    "APK001": "Application debugging",
    "APK002": "Cleartext traffic",
    "APK003": "Backups",
    "APK004": "Exported components",
    "APK005": "Deprecated digest",
    "APK006": "WebView debugging",
    **{rule: details.title for rule, details in CODE_CHECKS.items()},
}
MANIFEST_ATTRIBUTES = {"APK001": "debuggable", "APK002": "usesCleartextTraffic", "APK003": "allowBackup"}
COVERAGE_NOTE = "Counts reflect findings in this run. Coverage describes saved evidence and may be limited by static recovery."


def rule_coverage(result: dict) -> list[dict]:
    evidence = result.get("evidence", {})
    metadata = result.get("metadata", {})
    counts = Counter(finding.get("rule_id") for finding in result.get("findings", [])
                     if finding.get("classification") != "Unsupported AI claim")
    if result.get("analysis_kind") != "apk":
        return []
    scope = _android_scope(evidence, metadata)
    return [{"Rule": rule, "Check": title, "Coverage": scope[rule][0],
             "Evidence available": scope[rule][1], "Findings": counts[rule]} for rule, title in ANDROID_CHECKS.items()]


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
        "code observations" in note.lower() for note in evidence.get("limitations", [])
    )):
        code_status = ("Partial evidence", f"{classes:,} recovered classes. The scan recorded recovery or output limits.")
    evaluated = set(evidence.get("code_rules", ("APK005", "APK006")))
    for rule in CODE_RULES:
        scope[rule] = code_status if rule in evaluated else (
            "Not evaluated", "This saved run predates the check. Scan the APK again."
        )
    return scope


def finding_excerpt(result: dict, finding: dict) -> tuple[str, str, str] | None:
    """Return a provenance label, one short line, and its display language."""
    if finding.get("classification") == "Unsupported AI claim":
        return None
    evidence = result.get("evidence", {})
    rows = [row for row in finding.get("evidence", []) if isinstance(row, dict)]
    for row in rows:
        if row.get("kind") == "Reconstructed Java" and isinstance(row.get("line"), int) and row.get("detail"):
            return _excerpt(f"Recovered Java · {row.get('source_class', '')}, line {row['line']}", row["detail"], "java")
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
    return None


def _excerpt(label: str, line: str, language: str) -> tuple[str, str, str]:
    line = " ".join(redact_text(line).split())
    return label, (line[:97] + "..." if len(line) > 100 else line), language
