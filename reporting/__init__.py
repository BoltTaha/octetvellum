"""Generate a PDF and portable JSON from the analyzed evidence record."""

from __future__ import annotations

import io
import json

from project_identity import APP_NAME, display_tools
from reporting.rule_evidence import COVERAGE_NOTE, finding_excerpt, rule_coverage
from security import redact_analysis


ANDROID_PERMISSION_MEANINGS = {
    "android.permission.ACCESS_NETWORK_STATE": "Check whether the device is connected to a network.",
    "android.permission.INTERNET": "Connect to the internet.",
    "android.permission.POST_NOTIFICATIONS": "Ask to show notifications on Android 13 and later.",
    "android.permission.RECEIVE_BOOT_COMPLETED": "Receive a signal after the device starts, for example to restore reminders.",
    "android.permission.SCHEDULE_EXACT_ALARM": "Request special access to schedule alarms for a precise time.",
    "android.permission.VIBRATE": "Use the device's vibration motor.",
}

PLAIN_FINDINGS = {
    "R001": "The file contains text labeled like a password or credential. Code also refers to that text.",
    "R002": "The code calls a routine that copies or formats data without taking the available space as an input. Review the surrounding size checks.",
    "R003": "The file calls an older security algorithm. Check what the app relies on it to protect.",
    "R004": "The code uses a generator designed for ordinary randomness. Check whether the values need to be unpredictable.",
    "R005": "The file's settings leave out the build protection named in the evidence.",
    "R006": "The file contains a value labeled as potentially sensitive. The report hides the value.",
    "APK001": "This build lets someone with debugging access inspect the app while it runs.",
    "APK002": "The app's settings allow network connections that may send data without encryption.",
    "APK003": "The app allows Android to back up its data. The backup rules control which data is included.",
    "APK005": "The recovered code calls an older method for producing a fingerprint of data. Check whether it protects anything sensitive.",
}


def finding_location(finding: dict) -> str:
    for evidence in finding.get("evidence", []):
        if isinstance(evidence, dict):
            location = evidence.get("component") or evidence.get("location") or evidence.get("function_name")
            if location:
                return str(location)
    return str(finding.get("target") or "")


def finding_summary(finding: dict) -> str:
    if finding.get("rule_id") == "APK004" and finding.get("classification") == "Manifest observation":
        return ("Android lets other apps call this component. The manifest lists no permission for callers. "
                "Some components need outside callers for features like sign-in. Review what this one allows.")
    if finding.get("classification") != "Unsupported AI claim" and finding.get("rule_id") in PLAIN_FINDINGS:
        return PLAIN_FINDINGS[finding["rule_id"]]
    return str(finding.get("explanation") or "")


def windows_scan_steps(result: dict) -> list[tuple[str, str]]:
    """Explain each stage using the evidence actually saved for this EXE."""
    metadata = result.get("metadata", {})
    if metadata.get("format") != "PE" or metadata.get("kind") != "EXE":
        return []

    functions = result.get("evidence", {}).get("functions", [])
    if functions:
        code_count = sum(bool(function.get("pseudocode")) for function in functions)
        recovery = (f"Ghidra identified {len(functions):,} functions in the saved evidence. "
                    f"It reconstructed readable C-like code for {code_count:,} of them.")
    else:
        recovery = "This result has no recovered functions. The remaining checks use the evidence available, such as file settings."

    return [
        ("Read the file", "OctetVellum read the Windows EXE's structure and build settings without running it."),
        ("Recover code", recovery),
        ("Check security patterns", "The rules compare file settings and recovered code with known warning signs. "
         "Each finding links to its evidence. The scan does not measure what happens when the program runs."),
    ]


def make_json(result: dict) -> bytes:
    if "tools" in result:
        result = dict(result, tools=display_tools(result["tools"]))
    return (json.dumps(redact_analysis(result), ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def make_pdf(result: dict) -> bytes:
    try:
        import cairo
    except ImportError as exc:
        raise RuntimeError("PDF downloads require Pycairo. Install the project dependencies first.") from exc

    result = redact_analysis(result)
    buffer = io.BytesIO()
    surface = cairo.PDFSurface(buffer, 595, 842)
    surface.set_metadata(cairo.PDF_METADATA_TITLE, f"{APP_NAME} Security Assessment")
    report = _Page(cairo.Context(surface))
    name = result.get("metadata", {}).get("filename", "Unnamed sample")
    report.title(APP_NAME)
    report.section("Security assessment")
    report.paragraph(name, size=15)
    mode = {"local": "Local analysis", "ai": "AI-assisted analysis"}.get(result.get("mode"), "Mode unavailable")
    report.paragraph(f"{mode}  |  {result.get('elapsed_seconds', 0):.2f} seconds")
    if result.get("complete") is False:
        report.paragraph("Partial inspection. The full analysis did not complete.")
    if result.get("report_explanations"):
        report.paragraph(result["report_explanations"])

    report.section("At a glance")
    findings = result.get("findings", [])
    rejected = result.get("rejected_findings", [])
    metadata = result.get("metadata", {})
    apk = result.get("analysis_kind") == "apk"
    if findings:
        counts = {level: sum(finding.get("severity") == level for finding in findings)
                  for level in ("critical", "high", "medium", "low", "info")}
        severity = ", ".join(f"{count} {level}" for level, count in counts.items() if count)
        report.paragraph(f"Findings to review  {len(findings)}" + (f" ({severity})" if severity else ""))
        report.paragraph("Severity describes possible impact. Confidence describes how strongly the evidence supports the observation.")
    else:
        report.paragraph("The completed checks produced no findings.")
    if apk:
        evidence = result.get("evidence", {})
        report.paragraph(f"Android package  {metadata.get('package_name') or 'Unavailable'}")
        report.paragraph(f"Permissions requested  {len(evidence.get('permissions', []))}")
        report.paragraph(_apk_coverage(evidence))

    if steps := windows_scan_steps(result):
        report.section("How this EXE was checked")
        for title, detail in steps:
            report.paragraph(f"{title}  |  {detail}")

    if findings:
        report.section("Findings and what to check")
        for finding in findings:
            _write_finding(report, result, finding)

    if coverage := rule_coverage(result):
        report.section("Rule coverage")
        report.paragraph(COVERAGE_NOTE)
        for row in coverage:
            report._reserve(36)
            report.paragraph(f"{row['Rule']}  |  {row['Check']}  |  {row['Findings']} finding(s)", size=10, accent=True)
            report.paragraph(f"{row['Coverage']}  |  {row['Evidence available']}", size=9)

    report.section("File information")
    for key, label in (
        ("filename", "Filename"), ("format", "Format"), ("kind", "Kind"), ("architecture", "Architecture"),
        ("size", "Size in bytes"), ("sha256", "SHA-256"), ("entry_point", "Entry point"),
        ("package_name", "Android package"), ("min_sdk", "Minimum SDK"), ("target_sdk", "Target SDK"),
    ):
        if key in metadata:
            report.paragraph(f"{label}  {metadata[key] if metadata[key] is not None else 'Unavailable'}")
    for level in metadata.get("execution_levels", []):
        report.paragraph(f"Requested Windows execution level  {level['level']}")
    if apk:
        _write_apk_evidence(report, evidence)
    report.section("Methods and tools")
    report.paragraph(result.get("methodology") or "Review the analysis record for the methods used.")
    for name, version in display_tools(result.get("tools", {})).items():
        if isinstance(version, dict):
            version = version.get("version") or version.get("detail") or "Unavailable"
        report.paragraph(f"{name}  {version or 'Unavailable'}")
    if result.get("mode") == "ai":
        session = result.get("codex_session") or {}
        report.paragraph("Requested Codex model  " + (session.get("requested_model") or "Codex default"))
        for key, count in session.get("token_usage", {}).items():
            report.paragraph(f"Codex review {key.replace('_', ' ')}  {count:,}")

    report.section("Evidence validation")
    if result.get("mode") == "ai":
        report.paragraph(
            f"AI claims before validation {len(result.get('ai_findings', []))}  |  "
            f"Independent validation accepted {len(result.get('accepted_ai_findings', []))}  |  Rejected {len(rejected)}"
        )
    else:
        report.paragraph("Local rules checked evidence extracted from this file. This run used no AI model.")
    for claim in rejected:
        report.paragraph(f"{claim.get('rule_id', 'Unknown rule')}  {claim.get('classification', 'Unsupported AI claim')}", size=11)
        report.paragraph(_as_text(claim.get("reasons") or claim.get("reason") or claim.get("explanation") or "Unsupported claim."))

    report.section("Analysis limitations")
    for limitation in result.get("limitations", []):
        report.paragraph(limitation)
    if result.get("analysis_kind") == "binary":
        report.paragraph("Static evidence can be incomplete. Decompiled C-like pseudocode is a reconstruction.")
    report.paragraph("The displayed risk priority is an academic score and does not use CVSS.")
    report.finish()
    surface.finish()
    return buffer.getvalue()


def _as_text(value: object) -> str:
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return ", ".join(map(_as_text, value))
    return str(value)


def _apk_coverage(evidence: dict) -> str:
    recovered = len(evidence.get("classes", []))
    coverage = evidence.get("code_coverage") or {}
    total = coverage.get("total")
    if isinstance(total, int) and total > 0:
        return (f"Code coverage  {recovered:,} of {total:,} top-level classes recovered ({recovered / total:.1%}). "
                f"{coverage.get('omitted', 0):,} omitted. {coverage.get('errors', 0):,} decompiler errors.")
    return f"Code coverage  {recovered:,} classes recovered. Total class count unavailable."


def _write_apk_evidence(report: _Page, evidence: dict) -> None:
    report.section("Android permissions")
    report.paragraph("The manifest lists the permissions the app requests. Grants and runtime use depend on the device and app behavior.")
    permissions = evidence.get("permissions", [])
    for permission in permissions:
        meaning = ANDROID_PERMISSION_MEANINGS.get(permission)
        report.paragraph(f"{permission}  |  {meaning}" if meaning else permission, size=9)
    if not permissions:
        report.paragraph("No requested permissions were recorded.")

    references = evidence.get("permission_references", [])
    report.paragraph(f"Permission references found in recovered code  {len(references)}")
    for reference in references:
        report.paragraph(f"{reference['permission']}  |  {reference['class']} line {reference['line']}", size=9)
        report.paragraph(f"{reference['reference']}  {reference['snippet']}", size=9)

    report.section("Android components")
    report.paragraph("Exported components can be reached by other apps, subject to the app's access checks and platform rules.")
    components = evidence.get("components", [])
    for component in components:
        report._reserve(45)
        name = component.get("resolved_name") or component.get("name") or "Unnamed component"
        report.paragraph(f"{component.get('type', 'Component').capitalize()}  {name}", size=9)
        permission = component.get("permission") or "None declared"
        exported = component.get("exported") or "Not declared"
        report.paragraph(f"Manifest exported value  {exported}  |  Caller permission  {permission}", size=9)
    if not components:
        report.paragraph("No components were recorded.")

    report.section("Manifest settings and package contents")
    for setting, value in evidence.get("settings", {}).items():
        report.paragraph(f"{setting}  {value if value is not None else 'Not declared'}")
    for key, label in (("dex_entries", "DEX code files"), ("native_abis", "Native architectures")):
        report.paragraph(f"{label}  {', '.join(evidence.get(key, [])) or 'None recorded'}")


def _write_finding(report: _Page, result: dict, finding: dict) -> None:
    report._reserve(116)
    report.paragraph(f"{finding.get('rule_id', '')}  {finding.get('title', 'Finding')}", size=13)
    if location := finding_location(finding):
        report.paragraph(f"Where  {location}", accent=True)
    report.paragraph(
        f"{_as_text(finding.get('cwe') or 'CWE unavailable')}  |  Severity {_as_text(finding.get('severity', 'Unavailable'))}  |  "
        f"Confidence {_as_text(finding.get('confidence', 'Unavailable'))}  |  "
        f"Risk {_as_text(finding.get('risk_score', 'Unavailable'))}  |  Source {_as_text(finding.get('source', 'Unavailable'))}"
    )
    report.paragraph(_as_text(finding.get("classification", "")))
    summary = finding_summary(finding)
    if finding.get("plain_language"):
        report.paragraph(f"Codex explanation  {finding['plain_language']}")
    else:
        report.paragraph(summary)
    if finding.get("explanation") and (finding.get("plain_language") or finding["explanation"] != summary):
        report.paragraph(f"Rule explanation  {finding['explanation']}", size=9)
    if finding.get("remediation"):
        report.paragraph(f"What to check  {_as_text(finding['remediation'])}")
    if excerpt := finding_excerpt(result, finding):
        label, code, _ = excerpt
        report._reserve(46)
        report.paragraph(f"Evidence excerpt  |  {label}", size=9, accent=True)
        report.snippet(code)
    for evidence in finding.get("evidence", []):
        if isinstance(evidence, dict):
            location = next((evidence[key] for key in ("location", "source_class", "function_name", "function", "address")
                             if evidence.get(key)), "")
            if evidence.get("line") is not None:
                location = f"{location} line {evidence['line']}".strip()
            description = evidence.get("detail") or evidence.get("description") or ""
            if evidence.get("kind") == "Reconstructed Java" and excerpt:
                description = "Recovered Java statement"
            details = "  ".join(_as_text(part) for part in (location, description, evidence.get("id")) if part)
            if details:
                report.paragraph(f"Evidence  {details}", size=9)
        else:
            report.paragraph(f"Evidence  {_as_text(evidence)}", size=9)
    if finding.get("limitations"):
        report.paragraph(f"Limitations  {_as_text(finding['limitations'])}", size=9)


class _Page:
    """Small paginated Pycairo layout for textual evidence."""

    LEFT = 46
    RIGHT = 549
    BOTTOM = 777

    def __init__(self, context):
        self.context = context
        self.page_number = 0
        self._new_page()

    def _new_page(self) -> None:
        self.page_number += 1
        self.y = 58
        self.context.set_source_rgb(0.98, 0.97, 0.94)
        self.context.paint()
        self._text(f"{APP_NAME.upper()}  /  STATIC SECURITY ASSESSMENT", 9, self.LEFT, 30, accent=True)
        self.context.set_source_rgb(0.87, 0.83, 0.77)
        self.context.set_line_width(0.7)
        self.context.move_to(self.LEFT, 39)
        self.context.line_to(self.RIGHT, 39)
        self.context.stroke()

    @staticmethod
    def _clean(text: object) -> str:
        return "".join(char for char in str(text) if char.isprintable() or char in "\n\t")

    def _font(self, size: int, serif: bool) -> None:
        self.context.select_font_face("Serif" if serif else "Sans")
        self.context.set_font_size(size)

    def _text(self, text: str, size: int, x: int, y: int, *, serif=False, accent=False, mono=False) -> None:
        if mono:
            self.context.select_font_face("Monospace")
            self.context.set_font_size(size)
        else:
            self._font(size, serif)
        color = (0.59, 0.29, 0.16) if accent else (0.18, 0.16, 0.13)
        self.context.set_source_rgb(*color)
        self.context.move_to(x, y)
        self.context.show_text(text)

    def _fits(self, text: str) -> bool:
        return self.context.text_extents(text).x_advance <= self.RIGHT - self.LEFT

    def _wrap(self, text: str, size: int, serif: bool):
        self._font(size, serif)
        for paragraph in text.splitlines():
            line = ""
            for word in paragraph.split():
                candidate = f"{line} {word}" if line else word
                if self._fits(candidate):
                    line = candidate
                    continue
                if line:
                    yield line
                    line = ""
                while word and not self._fits(word):
                    limit = min(len(word), 120)
                    while limit > 1 and not self._fits(word[:limit]):
                        limit -= 1
                    yield word[:limit]
                    word = word[limit:]
                line = word
            yield line

    def _reserve(self, points: int) -> None:
        if self.y + points > self.BOTTOM:
            self.finish()
            self._new_page()

    def paragraph(self, text: str, size=10, *, serif=False, accent=False) -> None:
        clean = self._clean(text)
        if not clean:
            return
        for line in self._wrap(clean, size, serif):
            self._reserve(size + 13)
            self.y += size + 4
            self._text(line, size, self.LEFT, self.y, serif=serif, accent=accent)
        self.y += 5

    def title(self, text: str) -> None:
        self.paragraph(text, size=35, serif=True)

    def snippet(self, line: str) -> None:
        self._reserve(17)
        self.y += 11
        self._text(self._clean(line), 8, self.LEFT + 8, self.y, mono=True)
        self.y += 7

    def section(self, text: str) -> None:
        self._reserve(54)
        self.y += 10
        self.paragraph(text, size=17, serif=True, accent=True)

    def finish(self) -> None:
        self._text(f"{APP_NAME}  |  {self.page_number}", 9, self.LEFT, 811, accent=True)
        self.context.show_page()
