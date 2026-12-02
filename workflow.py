"""Run static evidence extraction, independent checks, and optional Codex review."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore, Event

from engines.apk import ApkError, analyze_apk, read_apk
from engines.codex_engine import CodexError, codex_status, investigate, write_report_explanations
from engines.jadx_engine import jadx_status
from engines.process import ProcessError
from engines.rea_engine import ReaError, rea_android_available, static_inventory
from project_identity import APP_SLUG
from security import redact_analysis

ANDROID_DEMO_SHA256 = "a9eecf37b26cd084855c530db81c2bb1b91f4c1b095a04f47aa7c20e2791f686"
_LIMITER = BoundedSemaphore(1)


class DemoError(RuntimeError):
    """An action that cannot complete in the classroom workflow."""


def availability() -> dict:
    jadx = jadx_status()
    codex = codex_status()
    rea_ready, rea_detail = rea_android_available()
    return {
        "codex": codex,
        "apk": {"available": True, "detail": jadx["detail"] if jadx["available"] else f"Manifest inspection available. {jadx['detail']}"},
        "apk_code": jadx,
        "apk_rea": {"available": jadx["available"] and rea_ready, "detail": rea_detail if jadx["available"] else jadx["detail"]},
        "apk_ai": {
            "available": jadx["available"] and codex["available"] and rea_ready,
            "detail": next((item["detail"] for item in (jadx, codex) if not item["available"]), rea_detail),
        },
    }


def _original_name(path: Path, display_name: str | None) -> str:
    name = (display_name or path.name).replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^\w.() -]", "_", name, flags=re.ASCII).strip()[:160]
    return name or "sample"


def _check_cancel(cancel: Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise DemoError("Analysis cancelled.")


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
        claims, session = investigate(sample, job, {"observations": observations},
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


def _offline_inventory(raw, result, log, cancel, started):
    log("REA inventory", "Checking the classroom sample through the standalone REA MCP provider.")
    with TemporaryDirectory(prefix=f"{APP_SLUG}-rea-local-") as temporary:
        job = Path(temporary)
        sample = job / "sample.apk"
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
    rea_inventory: bool = False,
    explain_report: bool = False,
) -> dict:
    """Analyze an authorized APK without installing or launching it."""
    path = Path(path)
    if path.suffix.lower() != ".apk":
        raise DemoError("Upload an Android .apk file.")
    if mode not in ("local", "ai") or (rea_inventory and mode != "local"):
        raise DemoError("Unsupported analysis mode.")
    if mode == "ai" and not consent:
        raise DemoError("Explicit cloud-evidence consent is required for AI-assisted analysis.")
    if not _LIMITER.acquire(blocking=False):
        raise DemoError("Another analysis is active. Wait for it to finish or cancel it first.")
    try:
        started = time.monotonic()

        def log(stage: str, detail: str) -> None:
            _check_cancel(cancel)
            if on_log is not None:
                on_log(stage, str(redact_analysis(detail)))

        log("File validation", "Reading a bounded, regular APK input.")
        raw = read_apk(path)
        if mode == "ai" or rea_inventory:
            if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), ANDROID_DEMO_SHA256):
                raise DemoError("REA and AI review accept only the pinned Appium ApiDemos classroom APK. Use local analysis for other APKs.")
        result = analyze_apk(raw, _original_name(path, display_name), log, started, cancel=cancel)
        if mode == "ai":
            if not result["complete"]:
                raise DemoError("Android code recovery is required for AI review. " + result["limitations"][-1])
            result = _review_apk(raw, result, log, cancel)
            result["elapsed_seconds"] = round(time.monotonic() - started, 3)
            if explain_report:
                result = _explain_report(result, on_log, cancel)
        if rea_inventory:
            result = _offline_inventory(raw, result, log, cancel, started)
        return result
    except (ApkError, ProcessError, CodexError, ReaError, OSError) as exc:
        raise DemoError(str(redact_analysis(str(exc)))) from exc
    finally:
        _LIMITER.release()
