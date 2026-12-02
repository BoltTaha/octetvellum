"""Run static evidence extraction, independent checks, and optional Codex review."""

from __future__ import annotations

import hashlib
import hmac
import json
import platform
import re
import time
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore, Event

from engines.apk import APK_RULES, ApkError, analyze_apk
from engines.binary import MAX_BINARY_BYTES, BinaryValidationError, inspect_binary, read_binary
from engines.codex_engine import CodexError, codex_status, investigate, write_report_explanations
from engines.ghidra_engine import GhidraError, analyze_binary, ghidra_status
from engines.jadx_engine import jadx_status
from engines.php_engine import PhpError, analyze_php, php_status
from engines.process import ProcessError
from engines.rea_engine import ReaError, rea_android_available, rea_available, static_inventory
from project_identity import APP_SLUG, METADATA_READER
from security import redact_analysis, run_rules, validate_ai_findings
from security.redaction import known_sensitive_values

ROOT = Path(__file__).resolve().parent
MAX_FILE_SIZE = MAX_BINARY_BYTES
MAX_APK_SIZE = 64 * 1024 * 1024
ANDROID_DEMO_SHA256 = "a9eecf37b26cd084855c530db81c2bb1b91f4c1b095a04f47aa7c20e2791f686"
_LIMITER = BoundedSemaphore(1)


class DemoError(RuntimeError):
    """An action that cannot complete in the classroom workflow."""


def availability() -> dict:
    ghidra = ghidra_status()
    codex = codex_status()
    rea_ready, rea_detail = rea_available()
    jadx = jadx_status()
    rea_apk_ready, rea_apk_detail = rea_android_available()
    local_detail = "Offline executable analysis prerequisites available." if ghidra["available"] else ghidra["detail"]
    ai_blockers = []
    for ready, name, detail in (
        (ghidra["available"], "Ghidra", ghidra["detail"]), (rea_ready, "REA", rea_detail),
        (codex["available"], "Codex", codex["detail"]),
    ):
        if not ready:
            ai_blockers.append(f"{name} unavailable. {detail}")
    return {
        "ghidra": ghidra,
        "rea": {"available": rea_ready, "detail": rea_detail},
        "codex": codex,
        "local": {"available": ghidra["available"], "detail": local_detail},
        "apk": {"available": True, "detail": jadx["detail"] if jadx["available"] else f"Manifest inspection available. {jadx['detail']}"},
        "apk_code": jadx,
        "apk_rea": {"available": jadx["available"] and rea_apk_ready, "detail": rea_apk_detail if jadx["available"] else jadx["detail"]},
        "apk_ai": {"available": jadx["available"] and codex["available"] and rea_apk_ready,
                   "detail": next((item["detail"] for item in (jadx, codex) if not item["available"]),
                                  rea_apk_detail)},
        "ai": {
            "available": not ai_blockers,
            "detail": " ".join(ai_blockers) if ai_blockers else
                      "Prerequisites available. Restricted to project-built samples with cloud consent.",
        },
        "php": php_status(),
    }


def _original_name(path: Path, display_name: str | None) -> str:
    name = (display_name or path.name).replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^\w.() -]", "_", name, flags=re.ASCII).strip()[:160]
    return name or "sample"


def _check_cancel(cancel: Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise DemoError("Analysis cancelled.")


def _educational_fingerprint(digest: str) -> bool:
    """Require the upload to match the content of a current project-built sample."""
    try:
        mapping = json.loads((ROOT / "samples/build/sha256.json").read_text(encoding="utf-8"))
        relative = mapping.get(digest)
        if not isinstance(relative, str):
            return False
        path = (ROOT / relative).resolve(strict=True)
        if not path.is_relative_to((ROOT / "samples/bin").resolve()):
            return False
        if path.suffix.lower() not in (".exe", ".elf", ".dll"):
            return False
        return hmac.compare_digest(hashlib.sha256(read_binary(path)).hexdigest(), digest)
    except (OSError, ValueError, AttributeError):
        return False


def _unified_findings(local_findings: list[dict], accepted: list[dict]) -> list[dict]:
    local_keys = {(item["rule_id"], item["target"]) for item in local_findings}
    combined = local_findings + [item for item in accepted if (item["rule_id"], item["target"]) not in local_keys]
    return sorted(combined, key=lambda item: (-item["risk_score"], item["rule_id"], item["target"]))


def _review_apk(raw, result, log, cancel) -> dict:
    findings = result["local_findings"]
    selected = sorted(findings, key=lambda item: (item["rule_id"] == "APK004", -item["risk_score"]))[:40]
    observations = [{"rule_id": item["rule_id"], "id": item["evidence"][0]["id"], "title": item["title"],
                     "category": item["classification"], "detail": item["explanation"],
                     "severity": item["severity"], "confidence": item["confidence"]} for item in selected]
    by_evidence = {(item["rule_id"], item["id"]): finding for item, finding in zip(observations, selected, strict=True)}
    with TemporaryDirectory(prefix=f"{APP_SLUG}-android-review-") as temporary:
        job = Path(temporary)
        sample = job / "sample.apk"
        sample.write_bytes(raw)
        sample.chmod(0o400)
        log("AI review", "Starting consented review of classroom APK observation IDs and the REA Android inventory.")
        claims, session = investigate(sample, job, {"observations": observations}, android_rules=APK_RULES,
                                      on_log=lambda detail: log("AI review", detail), cancel=cancel)
    accepted, rejected = [], []
    seen = set()
    duplicates = 0
    for claim in claims:
        anchor = claim["evidence_ids"]
        key = (claim["rule_id"], anchor[0])
        if len(anchor) != 1 or key not in by_evidence:
            rejected.append({"rule_id": claim["rule_id"], "title": "Unsupported Android claim", "classification": "Unsupported AI claim",
                             "source": "AI-assisted", "reason": "The exact rule and evidence ID did not match a provided local observation."})
        elif key in seen:
            duplicates += 1
        else:
            seen.add(key)
            accepted.append(dict(by_evidence[key], source="AI-assisted", also_detected_locally=True))
    log("Evidence validation", f"Checked {len(claims)} Android proposals against independently recovered observations.")
    result.update(mode="ai", ai_findings=claims, accepted_ai_findings=accepted, rejected_findings=rejected,
                  duplicate_ai_claims=duplicates, codex_session=session)
    result["tools"]["REA MCP provider"] = "JADX"
    result["tools"]["Codex CLI"] = session.get("version")
    result["methodology"] += " REA verified the staged classroom APK inventory. Codex reviewed local observation labels and evidence IDs."
    if len(findings) > len(selected):
        result["limitations"].append(f"AI review was limited to {len(selected)} of {len(findings)} local Android observations.")
    return redact_analysis(result)


def _offline_inventory(raw, suffix, result, log, cancel, started):
    log("REA inventory", "Checking the classroom sample through the standalone REA MCP provider.")
    with TemporaryDirectory(prefix=f"{APP_SLUG}-rea-local-") as temporary:
        job = Path(temporary)
        sample = job / f"sample{suffix}"
        sample.write_bytes(raw)
        sample.chmod(0o400)
        try:
            inventory = static_inventory(sample, job, cancel=cancel)
        except ReaError as exc:
            _check_cancel(cancel)
            result["limitations"].append(f"Standalone REA inventory unavailable. {exc}")
            result["complete"] = False
            log("REA inventory", "The standalone REA check did not complete. Local evidence is still available.")
        else:
            result["tools"]["REA MCP provider"] = inventory["provider"]
            result["evidence"]["rea_inventory"] = inventory
            result["methodology"] += " An independent standalone REA inventory checked the same file hash."
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result


def _explain_report(result: dict, on_log, cancel) -> dict:
    if not result["findings"]:
        return result
    stage = "Report explanation"
    _check_cancel(cancel)
    if on_log:
        on_log(stage, "Asking Codex to explain verified findings in plain language.")
    started = time.monotonic()
    try:
        explanations = write_report_explanations(result["findings"], cancel=cancel)
    except (CodexError, ProcessError, OSError) as exc:
        _check_cancel(cancel)
        result["report_explanations"] = "Codex explanation unavailable. The report uses the local rule explanations."
        result["report_explanation_error"] = str(redact_analysis(str(exc)))[:700]
    else:
        _check_cancel(cancel)
        result["findings"] = [dict(finding, plain_language=explanations[index]) if index in explanations else finding
                              for index, finding in enumerate(result["findings"], 1)]
        result["report_explanations"] = f"Codex supplied plain-language explanations for {len(explanations)} of {len(result['findings'])} findings."
    result["elapsed_seconds"] = round(result["elapsed_seconds"] + time.monotonic() - started, 3)
    if on_log:
        on_log(stage, result["report_explanations"])
    return result


def analyze(
    path: str | Path,
    *,
    mode: str = "local",
    consent: bool = False,
    on_log: Callable[[str, str], None] | None = None,
    cancel: Event | None = None,
    display_name: str | None = None,
    metadata_only: bool = False,
    demo_upload: bool = False,
    rea_inventory: bool = False,
    explain_report: bool = False,
) -> dict:
    """Analyze one authorized file. Metadata-only diagnostics are opt-in and incomplete."""
    path = Path(path)
    extension = path.suffix.lower()
    if demo_upload and extension not in (".exe", ".apk"):
        raise DemoError("Upload a Windows .exe or Android .apk file.")
    if extension == ".apk" and metadata_only:
        raise DemoError("APK files use the Android manifest and code analysis workflow.")
    if mode not in ("local", "ai") or metadata_only and mode != "local":
        raise DemoError("Unsupported analysis mode.")
    if rea_inventory and (mode != "local" or metadata_only or extension not in (".exe", ".apk")):
        raise DemoError("Standalone REA inventory is available in local EXE and APK analysis.")
    if mode == "ai" and not consent:
        raise DemoError("Explicit cloud-evidence consent is required for AI-assisted analysis.")
    if not _LIMITER.acquire(blocking=False):
        raise DemoError("Another analysis is active. Wait for it to finish or cancel it first.")
    try:
        if extension == ".php":
            if mode != "local" or metadata_only:
                raise DemoError("PHP files use the local source analysis mode.")
            return analyze_php(path, display_name=_original_name(path, display_name), on_log=on_log, cancel=cancel)
        result = _analyze(path, mode, on_log, cancel, display_name, metadata_only, demo_upload, rea_inventory)
        if mode == "ai" and explain_report:
            return _explain_report(result, on_log, cancel)
        return result
    except (ApkError, BinaryValidationError, GhidraError, PhpError, ProcessError, CodexError, ReaError, OSError) as exc:
        raise DemoError(str(redact_analysis(str(exc)))) from exc
    finally:
        _LIMITER.release()


def _analyze(path, mode, on_log, cancel, display_name, metadata_only, demo_upload, rea_inventory) -> dict:
    started = time.monotonic()

    def log(stage: str, detail: str) -> None:
        _check_cancel(cancel)
        if on_log is not None:
            on_log(stage, str(redact_analysis(detail)))

    log("File validation", "Reading a bounded, regular analysis input.")
    android = path.suffix.lower() == ".apk"
    limit = MAX_APK_SIZE if android else MAX_FILE_SIZE
    raw = read_binary(path, max_bytes=limit)
    if rea_inventory and not (hmac.compare_digest(hashlib.sha256(raw).hexdigest(), ANDROID_DEMO_SHA256) if android
                              else _educational_fingerprint(hashlib.sha256(raw).hexdigest())):
        raise DemoError("Standalone REA verification accepts only the verified classroom samples.")
    if android:
        if mode == "ai" and not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), ANDROID_DEMO_SHA256):
            raise DemoError("AI review accepts only the pinned Appium ApiDemos classroom APK. Use local analysis for other APKs.")
        result = analyze_apk(raw, _original_name(path, display_name), log, started, cancel=cancel)
        if mode == "ai":
            if not result["complete"]:
                raise DemoError("Android code recovery is required for AI review. " + result["limitations"][-1])
            result = _review_apk(raw, result, log, cancel)
            result["elapsed_seconds"] = round(time.monotonic() - started, 3)
        if rea_inventory:
            result = _offline_inventory(raw, ".apk", result, log, cancel, started)
        return result
    if mode == "ai" and not _educational_fingerprint(hashlib.sha256(raw).hexdigest()):
        raise DemoError("AI review accepts only the current project-built classroom fixtures listed in the hash manifest.")

    with TemporaryDirectory(prefix=f"{APP_SLUG}-analysis-") as temporary:
        job_root = Path(temporary)
        suffix = ".exe" if raw.startswith(b"MZ") else ".elf"
        if suffix == ".exe" and _original_name(path, display_name).lower().endswith(".dll"):
            suffix = ".dll"
        sample = job_root / ("sample" + suffix)
        sample.write_bytes(raw)
        sample.chmod(0o400)
        del raw
        log("Binary inspection", "Checking the signature and parsing the file's binary tables.")
        metadata = inspect_binary(sample)
        if demo_upload and (metadata.get("format") != "PE" or metadata.get("kind") != "EXE"):
            raise DemoError("The .exe upload must contain a Windows PE executable.")
        metadata["filename"] = _original_name(path, display_name)
        tools = {METADATA_READER: "Project code", "Python": platform.python_version()}
        if metadata_only:
            extracted = {"functions": [], "strings": [], "limitations": [
                "Metadata-only diagnostic. Ghidra functions, disassembly, pseudocode and references were not collected."
            ]}
        else:
            log("Reverse engineering", "Starting Ghidra Headless in the isolated static analysis worker.")
            extracted = analyze_binary(sample, on_log=lambda text: log("Reverse engineering", text), cancel=cancel)
            tools["Ghidra Headless"] = extracted.get("tool_version") or "Version unavailable"
        evidence = {**extracted, "metadata": metadata}
        log("Evidence extraction", f"Collected {len(evidence.get('functions', []))} functions and {len(evidence.get('strings', []))} strings.")
        log("Custom rule execution", "Checking independent security rules against the extracted evidence.")
        local_findings = run_rules(evidence)

        claims, accepted, rejected = [], [], []
        codex_session = None
        duplicate_claims = 0
        before_validation_seconds = None
        if mode == "ai":
            rea_ready, detail = rea_available()
            if not rea_ready:
                raise DemoError(f"REA Ghidra provider is unavailable. {detail}")
            log("AI investigation", "Sending the agreed educational evidence to an isolated Codex CLI session.")
            claims, codex_session = investigate(
                sample, job_root, evidence, on_log=lambda text: log("AI investigation", text), cancel=cancel
            )
            tools["Codex CLI"] = codex_session["version"]
            tools["Codex model selection"] = codex_session["requested_model"] or "CLI default (model ID not reported)"
            tools["REA MCP"] = "6.10.1 (configured release)"
            before_validation_seconds = round(time.monotonic() - started, 3)
            log("Evidence validation", f"Checking {len(claims)} AI claims against the independent rule evidence.")
            validation = validate_ai_findings(claims, evidence, local_findings)
            accepted, rejected = validation["accepted"], validation["rejected"]
            duplicate_claims = validation["duplicate_count"]
        else:
            log("Evidence validation", "Local findings include only the evidence required by their rule.")

        limitations = list(dict.fromkeys(extracted.get("limitations", []) + metadata.get("metadata_limitations", [])))
        if not metadata_only:
            limitations.append("Static checks do not establish runtime reachability or exploitability.")
        complete = not (
            metadata_only or extracted.get("analysis_timed_out")
            or extracted.get("decompiler_available") is False or not extracted.get("functions")
        )
        log("Report generation", "Preparing the redacted evidence record for JSON and PDF export.")
        result = {
            "schema_version": 1,
            "analysis_kind": "binary",
            "mode": mode,
            "complete": complete,
            "metadata": metadata,
            "evidence": extracted,
            "tools": tools,
            "findings": _unified_findings(local_findings, accepted),
            "local_findings": local_findings,
            "accepted_ai_findings": accepted,
            "rejected_findings": rejected,
            "ai_findings": claims,
            "duplicate_ai_claims": duplicate_claims,
            "codex_session": codex_session,
            "limitations": limitations,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "before_validation_seconds": before_validation_seconds,
            "methodology": (
                "Bounded PE/ELF metadata inspection and independent rules for available fields."
                if metadata_only else
                "PE/ELF metadata inspection, isolated Ghidra Headless analysis, and independent contextual rules. "
                + ("REA inspected the staged classroom file and Python validated the proposals from Codex." if mode == "ai" else "")
            ).strip(),
        }
        if rea_inventory:
            result = _offline_inventory(sample.read_bytes(), ".exe", result, log, cancel, started)
        return redact_analysis(result, sensitive_values=known_sensitive_values(evidence))
