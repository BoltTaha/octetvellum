"""Analyze one educational PHP source file with isolated local Semgrep CE."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

from engines.binary import read_binary
from engines.ghidra_engine import _probe_isolation, _sandbox_prefix
from engines.process import run_tool
from security import redact_analysis
from security.redaction import known_sensitive_values
from security.risk_assessment import risk_score

ROOT = Path(__file__).resolve().parents[1]
SEMGREP_ENV = ROOT / ".tools/semgrep-venv"
RULES_PATH = ROOT / "security/php_rules.yml"
MAX_PHP_BYTES = 512 * 1024
_MAX_FINDINGS = 200
_RULES = {
    "PHP001": ("Hardcoded credential pattern", "CWE-798", "medium", "Remove the literal and load credentials from a protected secret store."),
    "PHP002": ("Request data reaches page output", "CWE-79", "medium", "Validate request data and apply output encoding for its HTML context."),
    "PHP003": ("Weak cryptographic hash in a security context", "CWE-327", "medium", "Choose a security-appropriate primitive. Use password_hash() for PHP password storage."),
    "PHP004": ("Request data reaches a SQL query argument", "CWE-89", "high", "Use a prepared statement and pass user data as bound parameters."),
}


class PhpError(RuntimeError):
    """The PHP input or isolated Semgrep scan could not be completed."""


def php_status() -> dict:
    executable = SEMGREP_ENV / "bin/semgrep"
    if not executable.is_file():
        return {"available": False, "detail": "Semgrep CE is missing. Run ./setup.sh --php.", "version": None}
    version = _package_version(executable.stat().st_mtime_ns)
    problem = _probe_isolation()
    return {"available": bool(version and not problem), "detail": problem or (
        f"Semgrep CE {version}, offline PHP rules available." if version else "Unable to read the installed Semgrep version."
    ), "version": version}


@lru_cache(maxsize=2)
def _package_version(_mtime: int) -> str | None:
    try:
        result = subprocess.run(
            [str(SEMGREP_ENV / "bin/python"), "-I", "-c", "from importlib.metadata import version; print(version('semgrep'))"],
            capture_output=True, text=True, timeout=5, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    version = result.stdout.strip()
    return version if re.fullmatch(r"\d+\.\d+\.\d+(?:[a-z0-9.+-]+)?", version) else None


def _collect_findings(output: str, source: str) -> tuple[list[dict], list[str]]:
    try:
        document = json.loads(output)
    except (ValueError, RecursionError) as exc:
        raise PhpError("Semgrep output was not valid JSON.") from exc
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise PhpError("Semgrep output did not contain the results list.")
    rows = document["results"]
    lines = source.splitlines()
    findings = []
    seen = set()
    limitations = ["Semgrep CE rules cover the configured intrafile patterns and do not establish runtime behavior."]
    if document.get("errors"):
        raise PhpError("Semgrep reported a parsing or analysis error. Check that the PHP fixture uses supported syntax.")
    for item in rows:
        if not isinstance(item, dict):
            raise PhpError("Semgrep produced an invalid finding record.")
        rule_id = str(item.get("check_id", ""))
        raw_start = item.get("start")
        raw_end = item.get("end")
        start = raw_start.get("line") if isinstance(raw_start, dict) else None
        end = raw_end.get("line") if isinstance(raw_end, dict) else None
        if rule_id not in _RULES or type(start) is not int or type(end) is not int or not 1 <= start <= end <= len(lines):
            raise PhpError("Semgrep returned a finding outside the approved rule and source-line schema.")
        identity = (rule_id, start, end)
        if identity in seen:
            continue
        if len(findings) >= _MAX_FINDINGS:
            limitations.append(f"PHP finding display capped at {_MAX_FINDINGS} distinct matches.")
            break
        seen.add(identity)
        title, cwe, severity, remediation = _RULES[rule_id]
        excerpt = "[redacted credential assignment]" if rule_id == "PHP001" else "\n".join(lines[start - 1:min(end, start + 3)])[:1600]
        detail = f"Line {start}" if start == end else f"Lines {start}–{end}"
        findings.append({
            "rule_id": rule_id,
            "title": title,
            "cwe": cwe,
            "severity": severity,
            "confidence": "medium",
            "classification": "Potential vulnerability",
            "source": "Semgrep",
            "evidence_strength": "moderate",
            "risk_score": risk_score(severity, "medium", "moderate", severity),
            "target": f"line:{start}:{end}",
            "source_line": start,
            "source_end_line": end,
            "source_excerpt": excerpt,
            "remediation": remediation,
            "explanation": f"Semgrep rule {rule_id} matched the observed source pattern at {detail.lower()}.",
            "limitations": limitations[0],
            "evidence": [{"id": f"{rule_id}:{start}:{end}", "kind": "PHP source", "detail": f"{detail}\n{excerpt}"}],
        })
    findings.sort(key=lambda item: (-item["risk_score"], item["source_line"], item["rule_id"]))
    return findings, limitations


def analyze_php(path, *, display_name=None, on_log=None, cancel=None) -> dict:
    start = time.monotonic()
    status = php_status()
    if not status["available"]:
        raise PhpError(status["detail"])

    def emit(stage, message):
        if cancel is not None and cancel.is_set():
            raise PhpError("Analysis cancelled.")
        if on_log is not None:
            on_log(stage, message)

    emit("File validation", "Reading a bounded, regular UTF-8 PHP source file.")
    raw = read_binary(path)
    if len(raw) > MAX_PHP_BYTES:
        raise PhpError("The PHP source file exceeds 512 KiB.")
    try:
        source = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise PhpError("The PHP source file must be UTF-8.") from exc
    if "\x00" in source or not re.search(r"<\?(?:php\b|=)", source[:4096], re.I):
        raise PhpError("The source must contain a PHP opening tag within the first 4 KiB.")

    with TemporaryDirectory(prefix="octetvellum-php-") as temporary:
        workdir = Path(temporary)
        sample = workdir / "sample.php"
        sample.write_bytes(raw)
        sample.chmod(0o400)
        emit("Custom rule execution", "Running four local Semgrep rules in the offline worker.")
        # Semgrep relaunches its sibling entry point, whose shebang uses the installed venv path.
        command = [
            *_sandbox_prefix(), "--ro-bind", str(SEMGREP_ENV), str(SEMGREP_ENV),
            "--ro-bind-try", "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt",
            "--ro-bind", str(RULES_PATH), "/config/php_rules.yml",
            "--ro-bind", str(sample), "/input/sample.php", "--chdir", "/input",
            "--setenv", "HOME", "/tmp", "--setenv", "PATH", f"{SEMGREP_ENV / 'bin'}:/usr/bin:/bin",
            "--setenv", "SEMGREP_SEND_METRICS", "off", "--setenv", "SEMGREP_ENABLE_VERSION_CHECK", "0",
            "--", "/usr/bin/prlimit", "--as=3221225472", "--cpu=30:35", "--fsize=8388608", "--nofile=128", "--core=0", "--",
            str(SEMGREP_ENV / "bin/semgrep"), "scan", "--oss-only", "--config", "/config/php_rules.yml",
            "--json", "--metrics", "off", "--disable-version-check", "--disable-nosem", "--no-rewrite-rule-ids",
            "--strict", "--jobs", "1", "--max-target-bytes", str(MAX_PHP_BYTES), "--", "/input/sample.php",
        ]
        code, output, _ = run_tool(command, cwd=workdir, env={}, timeout=50, cancel=cancel)
    if code:
        raise PhpError(f"The isolated Semgrep process exited with status {code}. Run ./setup.sh --php to check the engine.")
    emit("Evidence extraction", "Validating Semgrep matches against the uploaded source lines.")
    findings, limitations = _collect_findings(output, source)
    emit("Report generation", f"Preparing a redacted report for {len(findings)} PHP finding(s).")
    result = {
        "schema_version": 1, "analysis_kind": "php", "mode": "local", "complete": True,
        "metadata": {"filename": display_name or Path(path).name, "size": len(raw), "format": "PHP", "kind": "Source",
                     "sha256": hashlib.sha256(raw).hexdigest()},
        "evidence": {"source_findings": findings, "limitations": limitations}, "tools": {"Semgrep CE": status["version"]},
        "findings": findings, "local_findings": findings, "ai_findings": [], "accepted_ai_findings": [], "rejected_findings": [],
        "limitations": limitations, "elapsed_seconds": round(time.monotonic() - start, 3),
        "methodology": "Offline Semgrep Community Edition with four project rules for PHP source analysis.",
    }
    return redact_analysis(result, sensitive_values=known_sensitive_values(source))
