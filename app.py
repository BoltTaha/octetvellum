"""Local Streamlit dashboard for the OctetVellum analysis workflow."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from queue import Empty, SimpleQueue
from tempfile import TemporaryDirectory
from uuid import uuid4

import streamlit as st

from engines.apk import MAX_APK_SIZE, ApkError, read_apk
from project_identity import APP_NAME, APP_SLUG, display_tools
from reporting import ANDROID_PERMISSION_MEANINGS, finding_location, finding_summary, make_json, make_pdf
from reporting.code_export import make_code_zip
from reporting.rule_evidence import COVERAGE_NOTE, finding_excerpt, rule_coverage
from reporting.source_comparison import compare_eventora
from run_history import list_runs, load_result, save_run
from security.redaction import redact_text
from workflow import ANDROID_DEMO_SHA256, DemoError, analyze, availability


ROOT = Path(__file__).resolve().parent
PAGES = (
    "New Analysis",
    "Overview",
    "Saved Runs",
    "Live Analysis",
    "Reverse Engineering Explorer",
    "Vulnerability Dashboard",
    "Comparison",
    "Security Report",
)
ENGINE_LABELS = {
    "apk": "Local APK analysis",
    "apk_ai": "AI-assisted classroom review",
    "apk_rea": "REA inventory",
    "codex": "Codex CLI authentication",
}
SEVERITY_COLORS = {
    "Critical": "#963D36",
    "High": "#B34E43",
    "Medium": "#A47735",
    "Low": "#527A60",
    "Info": "#766E61",
    "Unspecified": "#766E61",
}
LOGGER = logging.getLogger(__name__)


@dataclass
class AnalysisJob:
    filename: str
    mode: str
    sha256: str
    format: str
    size: int
    id: str = field(default_factory=lambda: uuid4().hex)
    started: float = field(default_factory=time.monotonic)
    cancel: threading.Event = field(default_factory=threading.Event)
    messages: SimpleQueue = field(default_factory=SimpleQueue)
    events: deque = field(default_factory=lambda: deque(maxlen=300))
    status: str = "Running"
    stage: str = "Starting analysis"
    finished: float | None = None
    error: str = ""
    partial: bool = False

    @property
    def elapsed(self) -> float:
        endpoint = self.finished if self.finished is not None else time.monotonic()
        return endpoint - self.started


def _worker(job: AnalysisJob, content: bytes, consent: bool, rea_inventory: bool) -> None:
    def on_log(stage: str, message: str) -> None:
        job.messages.put(("log", (time.monotonic() - job.started, stage, message)))

    result = None
    error = ""
    try:
        with TemporaryDirectory(prefix=f"{APP_SLUG}-upload-") as temp:
            path = Path(temp) / "sample.apk"
            path.write_bytes(content)
            path.chmod(0o400)
            result = analyze(
                path,
                mode=job.mode,
                consent=consent,
                on_log=on_log,
                cancel=job.cancel,
                display_name=job.filename,
                rea_inventory=rea_inventory,
                explain_report=job.mode == "ai",
            )
    except (DemoError, OSError) as exc:
        error = redact_text(str(exc))
    except Exception as exc:
        LOGGER.error("Analysis terminated with %s", type(exc).__name__)
        error = f"Analysis terminated with an internal {type(exc).__name__}."

    run = {
        "id": job.id, "filename": job.filename, "format": job.format, "sha256": job.sha256,
        "size": job.size, "mode": job.mode, "finished_at": datetime.now(timezone.utc).isoformat(),
        "elapsed": time.monotonic() - job.started, "error": error, "has_result": result is not None,
        "status": "Cancelled" if result is None and job.cancel.is_set() else "Failed",
        "findings": None, "recovered": None, "permissions": None,
    }
    if result is not None:
        evidence = result.get("evidence", {})
        run.update(
            status="Partial" if result.get("complete") is False else "Completed",
            findings=len(result.get("findings", [])),
            recovered=len(evidence.get("classes", [])),
            permissions=len(evidence.get("permissions", [])),
        )
    try:
        save_run(run, result)
    except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
        LOGGER.error("Run history write failed with %s", type(exc).__name__)
        job.messages.put(("finished", (run, False, result)))
    else:
        job.messages.put(("finished", (run, True, None)))


def _collect_job(job: AnalysisJob) -> bool:
    while True:
        try:
            kind, value = job.messages.get_nowait()
        except Empty:
            return False

        if kind == "log":
            job.events.append(value)
            job.stage = value[1]
            continue

        run, saved, result = value
        job.finished = job.started + run["elapsed"]
        job.status = "Completed" if run["has_result"] else run["status"]
        job.partial = run["status"] == "Partial"
        job.error = run["error"]
        if not saved:
            st.session_state.unsaved_runs[run["id"]] = (run, result)
        if run["has_result"]:
            st.session_state.next_analysis = run["id"]
        return True


def _goto(page: str) -> None:
    st.session_state.page = page


def _mode_name(mode: str) -> str:
    return {"local": "Local static analysis", "ai": "AI-assisted analysis"}.get(mode, str(mode))


def _display_name(name: str) -> str:
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1]
    return redact_text(re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "_", leaf)[:200])


def _row_data(rows: list, fields: dict[str, str]) -> list[dict]:
    return [
        {label: row.get(key) for key, label in fields.items()}
        for row in rows
        if isinstance(row, dict)
    ]


def _table(rows: list, message: str = "No entries were extracted.") -> None:
    if rows:
        st.dataframe(rows, hide_index=True)
    else:
        st.caption(message)


def _plain(label: str, value: object) -> None:
    st.markdown(f"**{label}**")
    st.text(str(value) if value not in (None, "") else "Unavailable")


@st.cache_data(ttl=15, show_spinner=False)
def _availability() -> dict:
    return availability()


def _status_card(title: str, status: dict) -> None:
    ready = bool(status.get("available"))
    pill_class = "ra-ready" if ready else "ra-unavailable"
    pill_label = "Available" if ready else "Unavailable"
    st.markdown(
        f'<div class="ra-card"><div class="ra-card-title">{escape(title)}</div>'
        f'<span class="ra-pill {pill_class}">{pill_label}</span>'
        f'<div class="ra-card-detail">{escape(str(status.get("detail", "Status unavailable")))}</div></div>',
        unsafe_allow_html=True,
    )


def _overview(statuses: dict) -> None:
    st.markdown(
        '<div class="ra-hero"><p class="ra-label">Information Security Lab</p>'
        f'<h1>{APP_NAME}</h1><p>Android APK analysis and security evidence</p></div>',
        unsafe_allow_html=True,
    )
    left, right, activity = st.columns([1.2, 1.1, 2])
    left.button("New analysis", type="primary", on_click=_goto, args=("New Analysis",), key="hero_new")
    right.button("Saved runs", on_click=_goto, args=("Saved Runs",), key="hero_saved")
    activity.button("View live activity", on_click=_goto, args=("Live Analysis",), key="hero_live")

    with st.expander("Analysis engines and sign-in"):
        if st.button("Refresh status", key="refresh_tools"):
            _availability.clear()
            st.rerun()
        for keys in (("apk", "apk_ai"), ("apk_rea", "codex")):
            for column, key in zip(st.columns(len(keys)), keys, strict=True):
                with column:
                    _status_card(ENGINE_LABELS[key], statuses.get(key, {}))


def _new_analysis(statuses: dict, job: AnalysisJob | None, history: list[dict]) -> None:
    st.title("New analysis")
    busy = job is not None and job.status == "Running"
    if busy:
        st.info("An analysis is in progress. Open Live Analysis to view its processing log.")
        cancelled = job.cancel.is_set()
        st.button(
            "Cancelling…" if cancelled else "Cancel analysis", key="cancel_from_upload",
            disabled=cancelled, on_click=job.cancel.set,
        )
    st.caption("Choose an Android APK you are authorized to inspect. The app reads it without installing or running it.")
    upload = st.file_uploader(
        "Android APK",
        type=["apk"],
        help=f"APK up to {MAX_APK_SIZE // 1024 ** 2} MiB.",
    )
    if upload is None:
        st.button("Start analysis", type="primary", disabled=True)
        return

    display_name = _display_name(upload.name)
    st.text(f"{display_name}  •  {upload.size:,} bytes")
    if not 0 < upload.size <= MAX_APK_SIZE:
        st.error(f"The APK must be nonempty and at most {MAX_APK_SIZE // (1024 ** 2)} MiB.")
        st.button("Start analysis", type="primary", disabled=True)
        return
    if Path(display_name).suffix.lower() != ".apk" or bytes(upload.getbuffer()[:4]) != b"PK\x03\x04":
        st.error("Upload an Android APK whose contents match its extension.")
        st.button("Start analysis", type="primary", disabled=True)
        return

    digest = hashlib.sha256(upload.getbuffer()).hexdigest()
    _plain("SHA-256", digest)
    if any(run["sha256"] == digest and run["has_result"] for run in history):
        st.button("Open previous runs for this file", on_click=_show_saved_for_file, args=(digest,))
    apk_ai_allowed = digest == ANDROID_DEMO_SHA256
    mode = "local"
    if apk_ai_allowed:
        label = st.radio("Analysis mode", [_mode_name("local"), _mode_name("ai")], horizontal=True)
        mode = "ai" if label == _mode_name("ai") else "local"
    else:
        st.caption("Local static analysis")
    engine = statuses.get("apk_ai" if mode == "ai" else "apk", {})
    if not engine.get("available"):
        st.warning(str(engine.get("detail", "This analysis engine is unavailable.")))
    rea_inventory = False
    consent = False
    cycle = st.session_state.get("upload_cycle", 0)
    if apk_ai_allowed:
        if mode == "ai":
            consent = st.checkbox(
                "Allow Codex to review selected evidence and explain verified findings.",
                key=f"cloud_consent_{digest}_{cycle}",
            )
        else:
            rea = statuses.get("apk_rea", {})
            rea_inventory = st.checkbox("Verify inventory with standalone REA",
                                         key=f"offline_rea_{digest}_{cycle}", disabled=not rea.get("available"),
                                         help=rea.get("detail"))

    can_start = bool(engine.get("available") and not busy and (mode != "ai" or consent))
    st.caption("By starting, you confirm you have permission to analyze this APK.")
    if st.button("Start analysis", type="primary", disabled=not can_start):
        job = AnalysisJob(display_name, mode, digest, "APK", upload.size)
        st.session_state.job = job
        st.session_state.upload_cycle = cycle + 1
        threading.Thread(target=_worker, args=(job, upload.getvalue(), consent, rea_inventory), daemon=True).start()
        st.session_state.next_page = "Live Analysis"
        st.rerun()


def _job_card(job: AnalysisJob, *, full: bool) -> None:
    if full:
        st.text(f"{job.filename}  •  {_mode_name(job.mode)}")
    st.text(f"{'Partial' if job.partial else job.status}  •  {job.stage}  •  {job.elapsed:.1f} s")
    if job.error:
        st.code(job.error, language=None)

    if job.status == "Running" and full:
        cancelled = job.cancel.is_set()
        st.button("Cancelling…" if cancelled else "Cancel analysis", key="cancel_analysis", disabled=cancelled, on_click=job.cancel.set)

    if full:
        st.subheader("Processing log")
        if job.events:
            lines = [f"{elapsed:7.1f} s  [{stage}] {message}" for elapsed, stage, message in job.events]
            st.code("\n".join(lines), language=None)
        else:
            st.caption("Waiting for the first analyzer event.")
        if job.status == "Completed":
            st.button("Open evidence explorer", on_click=_open_saved, args=(job.id, "Reverse Engineering Explorer"))
        if job.status != "Running":
            st.button("Saved runs", on_click=_goto, args=("Saved Runs",))


@st.fragment(run_every=0.5)
def _running_activity(job: AnalysisJob, *, full: bool) -> None:
    if _collect_job(job):
        st.rerun(scope="app")
    _job_card(job, full=full)


def _live_analysis(job: AnalysisJob | None) -> None:
    st.title("Live analysis")
    if job is None:
        st.info("Start an analysis to see analyzer events and elapsed time.")
        st.button("Open new analysis", type="primary", on_click=_goto, args=("New Analysis",))
    elif job.status == "Running":
        _running_activity(job, full=True)
    else:
        _job_card(job, full=True)


def _history() -> list[dict]:
    try:
        saved = list_runs()
    except (OSError, sqlite3.Error):
        st.warning("Run history storage is unavailable. Check that the project can write to its history directory.")
        saved = []
    unsaved = [run for run, _ in st.session_state.unsaved_runs.values()]
    if unsaved:
        st.warning("Some runs are available only in this browser session because the disk write failed.")
    return sorted((run for run in saved + unsaved if run["format"] == "APK"), key=lambda run: (run["finished_at"], run["id"]), reverse=True)


def _saved_result(run_id: str) -> dict | None:
    if run_id in st.session_state.unsaved_runs:
        return st.session_state.unsaved_runs[run_id][1]
    try:
        return load_result(run_id)
    except (OSError, sqlite3.Error, ValueError):
        st.error("The evidence for this saved run could not be read.")
        return None


def _open_saved(run_id: str, page: str) -> None:
    st.session_state.next_analysis = run_id
    _goto(page)


def _show_saved_for_file(digest: str) -> None:
    st.session_state.saved_search = digest
    _goto("Saved Runs")


def _finished_label(run: dict) -> str:
    return datetime.fromisoformat(run["finished_at"]).astimezone().strftime("%d %b %Y, %H:%M:%S %Z")


def _saved_runs(history: list[dict]) -> None:
    st.title("Saved runs")
    st.caption("Open earlier results, including recovered code and permissions, without analyzing the file again.")
    if not history:
        st.info("Run an analysis to start your local history.")
        st.button("New analysis", type="primary", on_click=_goto, args=("New Analysis",))
        return
    term = st.text_input("Search by filename or SHA-256", key="saved_search").strip().casefold()
    visible = _search(history, term, "filename", "sha256")
    st.caption(f"{len(visible)} of {len(history)} runs")
    if not visible:
        st.info("No runs match the current filters.")
        return

    _table([
        {"File": run["filename"], "Format": run["format"], "Mode": _mode_name(run["mode"]), "Status": run["status"],
         "Findings": run["findings"], "Time (s)": round(run["elapsed"], 1), "Finished": _finished_label(run)}
        for run in visible
    ])
    entries = {run["id"]: run for run in visible}
    selected = st.selectbox("Select a run", list(entries), format_func=lambda key: _entry_label(entries[key]))
    run = entries[selected]
    _plain("SHA-256", run["sha256"])
    st.text(f"{run['size']:,} bytes • {run['status']} • {_finished_label(run)}")
    if not run["has_result"]:
        if run["error"]:
            st.text(run["error"])
        return
    st.text(f"{run['permissions']} declared permissions • {run['recovered']} recovered classes")
    columns = st.columns(3)
    for column, label, page in zip(columns, ("Open evidence", "View findings", "Security report"),
                                  ("Reverse Engineering Explorer", "Vulnerability Dashboard", "Security Report"), strict=True):
        column.button(label, type="primary" if label == "Open evidence" else "secondary", on_click=_open_saved, args=(selected, page))


def _search(rows: list, term: str, *fields: str) -> list:
    return [row for row in rows if any(term in str(row.get(key, "")).casefold() for key in fields)]


def _open_code(target: str) -> None:
    st.session_state.code_anchor = target
    _goto("Reverse Engineering Explorer")


def _explorer(result: dict) -> None:
    st.title("Reverse engineering explorer")
    metadata = result.get("metadata", {})
    anchor = st.session_state.pop("code_anchor", None)
    if inventory := result.get("evidence", {}).get("rea_inventory"):
        st.caption(f"Standalone REA / JADX verified {inventory['class_count']} classes.")
    st.text(str(metadata.get("filename", "")))
    evidence = result.get("evidence", {})
    _plain("Android package", metadata.get("package_name"))
    _plain("Minimum SDK", metadata.get("min_sdk"))
    _plain("Target SDK", metadata.get("target_sdk"))
    _plain("SHA-256", metadata.get("sha256"))
    permission_tab, component_tab, code_tab, package_tab = st.tabs(
        ["Permissions", "Components", "Recovered code", "Package contents"],
        default="Recovered code" if anchor else "Permissions",
    )
    with permission_tab:
        st.caption("AndroidManifest.xml declares requests. The code table lists explicit permission references in recovered classes.")
        _table([{"Requested permission": permission, "What it allows": ANDROID_PERMISSION_MEANINGS.get(permission, "")}
                for permission in evidence.get("permissions", [])],
               "The manifest declares no requested permissions.")
        st.subheader("Permission references in code")
        _table(_row_data(evidence.get("permission_references", []), {
            "permission": "Permission", "class": "Recovered class", "line": "Code line", "reference": "Reference type", "snippet": "Evidence",
        }), "No explicit permission references were recovered.")
    with component_tab:
        _table(_row_data(evidence.get("components", []), {
            "type": "Component type", "name": "Name", "exported": "Declared exported value",
            "permission": "Declared permission", "source_class": "Recovered class",
        }), "The manifest declares no application components.")
    with code_tab:
        term = st.text_input("Search recovered Android classes and code").strip().casefold()
        classes = _search(evidence.get("classes", []), term, "name", "code")
        _plain("Recovered classes", len(evidence.get("classes", [])))
        if classes:
            index = next((i for i, row in enumerate(classes) if row["name"] == anchor), 0)
            selection = st.selectbox("Android class", range(len(classes)), index=index, format_func=lambda i: classes[i]["name"])
            st.code(classes[selection]["code"], language="java", line_numbers=True, height=540)
        else:
            st.caption("No recovered classes match this view.")
    with package_tab:
        _plain("DEX entries", ", ".join(evidence.get("dex_entries", [])))
        _plain("Native architectures", ", ".join(evidence.get("native_abis", [])))
        _table([{"Manifest setting": key, "Declared value": value} for key, value in evidence.get("settings", {}).items()])
    for limitation in result.get("limitations", []):
        st.caption(limitation)


def _finding_rows(findings: list) -> list[dict]:
    return _row_data(findings, {
        "rule_id": "Rule",
        "title": "Finding",
        "cwe": "CWE",
        "severity": "Severity",
        "confidence": "Confidence",
        "classification": "Classification",
        "source": "Source",
        "risk_score": "Priority score",
    })


def _finding_detail(result: dict, finding: dict, number: int) -> None:
    title = str(finding.get("title") or "Unspecified finding").replace("\n", " ")
    rule = str(finding.get("rule_id") or "Unspecified rule")
    location = finding_location(finding)
    component = location.rsplit(".", 1)[-1] if rule == "APK004" and location else ""
    label = f"{number}. {title}" + (f" · {component}" if component else "")
    with st.expander(label):
        if location:
            _plain("Where", location)
        if summary := finding.get("plain_language") or finding_summary(finding):
            _plain("Codex explanation" if finding.get("plain_language") else "What it means", summary)
        if excerpt := finding_excerpt(result, finding):
            label, code, language = excerpt
            rule_condition = finding.get("explanation")
            if rule_condition and rule_condition != summary:
                _plain("Rule condition", rule_condition)
            st.caption(label)
            st.code(code, language=None if language == "text" else language)
        if finding.get("remediation"):
            _plain("What to check", finding["remediation"])
        for key, label in (("limitations", "Limits of this finding"), ("reason", "Validation reason"),
                           ("ai_rationale", "Model rationale")):
            if finding.get(key):
                _plain(label, finding[key])
        st.caption(f"{rule} · Severity {finding.get('severity', 'unavailable')} · "
                   f"Confidence {finding.get('confidence', 'unavailable')} · {finding.get('source', 'Source unavailable')}")
        st.markdown("**Technical evidence**")
        evidence = finding.get("evidence", [])
        _table(_row_data(evidence, {"kind": "Kind", "location": "Location", "detail": "Observed evidence", "function": "Function", "source_class": "Class", "line": "Code line", "id": "ID"}), "No verified evidence associated with this entry.")
        target = next((row.get("source_class") or row.get("function") for row in evidence
                       if row.get("source_class") or row.get("function")), None)
        if target and st.session_state.get("page") == "Vulnerability Dashboard" and finding.get("classification") != "Unsupported AI claim":
            st.button("Open recovered code", key=f"source_{number}_{finding.get('rule_id')}", on_click=_open_code, args=(target,))


def _severity_chart(findings: list) -> None:
    if not findings:
        st.caption("No findings to plot for this analysis.")
        return
    counts: Counter[str] = Counter()
    for finding in findings:
        severity = str(finding.get("severity") or "Unspecified").title()
        counts[severity if severity in SEVERITY_COLORS else "Unspecified"] += 1
    largest = max(counts.values())
    items = []
    for level, color in SEVERITY_COLORS.items():
        count = counts[level]
        if level == "Unspecified" and not count:
            continue
        percentage = count * 100 / largest
        items.append(
            f'<li><span>{level}</span><div class="severity-track" aria-hidden="true">'
            f'<span class="severity-fill" style="width:{percentage:.1f}%;background:{color}"></span></div>'
            f'<span class="severity-count">{count}</span></li>'
        )
    st.markdown('<ul class="severity-chart" aria-label="Findings by severity">' + "".join(items) + "</ul>", unsafe_allow_html=True)


def _vulnerabilities(result: dict) -> None:
    st.title("Vulnerability dashboard")
    findings = result.get("findings", [])
    rejected = result.get("rejected_findings", [])
    st.metric("Findings to review", len(findings))
    if result.get("mode") == "ai":
        st.caption(f"{len(result.get('local_findings', []))} local findings · "
                   f"{len(result.get('accepted_ai_findings', []))} validated AI claims · {len(rejected)} rejected AI claims")
    if not findings and not rejected:
        st.info("The completed checks produced no findings.")
    if coverage := rule_coverage(result):
        with st.expander("Rule coverage"):
            st.caption(COVERAGE_NOTE)
            _table(coverage)
    page_size = 20
    start = 0
    if len(findings) > page_size:
        indices = range(0, len(findings), page_size)
        start = st.selectbox("Finding details", indices,
                             format_func=lambda index: f"{index + 1}–{min(index + page_size, len(findings))} of {len(findings)}")
    for number, finding in enumerate(findings[start:start + page_size], start + 1):
        _finding_detail(result, finding, number)
    if findings:
        with st.expander("Severity chart and finding table"):
            _severity_chart(findings)
            _table(_finding_rows(findings))
            st.caption(f"Priority is {APP_NAME}’s academic score. Severity and confidence are reported separately.")
    if rejected:
        st.subheader("Unsupported AI claims")
        for number, finding in enumerate(rejected, 1):
            _finding_detail(result, finding, number)


def _entry_label(entry: dict) -> str:
    return f"{entry['filename']} · {_mode_name(entry['mode'])} · {_finished_label(entry)} · {entry['id'][:6]}"


def _rule_counts(result: dict) -> Counter:
    return Counter((row.get("rule_id") or "Unspecified rule", row.get("cwe") or "—") for row in result.get("findings", []))


def _eventora_comparison(history: list[dict]) -> None:
    reference = json.loads((ROOT / "docs/demo/eventora-source.json").read_text(encoding="utf-8"))
    repository = f"https://github.com/{reference['repository']}"
    source = f"{repository}/blob/{reference['commit']}"
    st.caption("A pinned GitHub source snapshot is compared with a saved local APK scan. Matching evidence does not establish the exact build revision.")
    st.link_button(f"Source · {reference['commit'][:7]}", f"{repository}/commit/{reference['commit']}")
    st.caption(f"[Gradle configuration]({source}/{reference['build_file']}) · [Source manifest]({source}/{reference['manifest_file']})")
    scans = [run for run in history if run["format"] == "APK"]
    if not scans:
        st.info("Scan the Eventora APK under New Analysis to compare it here.")
        return

    expected = reference["apk_sha256"]
    default = next((index for index, run in enumerate(scans) if run["sha256"] == expected), 0)
    index = st.selectbox("Saved APK scan", range(len(scans)), index=default,
                         format_func=lambda i: _entry_label(scans[i]), key="eventora_saved_scan")
    result = _saved_result(scans[index]["id"])
    if result is None:
        return
    if result.get("metadata", {}).get("package_name") != reference["application_id"]:
        st.info(f"Select a saved scan for {reference['application_id']}.")
        return

    apk = None
    upload = st.file_uploader("Matching APK for asset checks", type=["apk"], key="eventora_apk",
                              help="Optional. OctetVellum can use the local classroom APK for the pinned scan.")
    try:
        bundled = ROOT / "Test/Eventora/app-release.apk"
        if upload is not None:
            if not 0 < upload.size <= MAX_APK_SIZE:
                raise ApkError(f"The APK must be nonempty and at most {MAX_APK_SIZE // (1024 ** 2)} MiB.")
            apk = upload.getvalue()
        elif scans[index]["sha256"] == expected and bundled.is_file():
            apk = read_apk(bundled)
    except ApkError as exc:
        st.warning(str(exc))

    comparison = compare_eventora(reference, result, apk)
    st.caption(f"APK SHA-256 · {comparison['apk_sha256']}")
    st.caption(comparison["archive_note"])
    _table(comparison["rows"])
    total = comparison["total_classes"]
    recovered = comparison["recovered_classes"]
    if isinstance(total, int) and total > 0:
        st.caption(f"JADX saved {recovered:,} of {total:,} top-level DEX classes. This count describes bounded export coverage.")
    st.caption("Flutter release builds store Dart as native code in libapp.so. This comparison uses JADX for the Android DEX layer.")

    st.subheader("MainActivity side by side")
    original, decompiled = st.columns(2)
    with original:
        st.link_button("Original Kotlin", f"{source}/{reference['activity_file']}")
        st.code(reference["activity_code"], language="kotlin", line_numbers=True)
    with decompiled:
        st.caption("Recovered Java-like code from JADX")
        if comparison["activity_code"]:
            st.code(comparison["activity_code"], language="java", line_numbers=True)
        else:
            st.info("The selected scan has no recovered MainActivity code.")


def _comparison(history: list) -> None:
    st.title("Comparison")
    analysis_tab, validation_tab, eventora_tab = st.tabs(["Compare analyses", "AI evidence validation", "Eventora source"])
    with analysis_tab:
        if len(history) < 2:
            st.info("Complete two analyses to compare modes or educational sample variants.")
        else:
            left_column, right_column = st.columns(2)
            baseline = 1
            left_index = left_column.selectbox("Baseline analysis", range(len(history)), index=baseline, format_func=lambda i: _entry_label(history[i]))
            alternatives = [index for index in range(len(history)) if index != left_index]
            right_index = right_column.selectbox("Comparison analysis", alternatives, format_func=lambda i: _entry_label(history[i]))
            left, right = (_saved_result(history[index]["id"]) for index in (left_index, right_index))
            if left is not None and right is not None:
                left_counts, right_counts = _rule_counts(left), _rule_counts(right)
                st.caption("Findings are grouped by rule and CWE across the two analyses.")
                _table([
                    {"Rule": rule, "CWE": cwe, "Baseline": left_counts[rule, cwe], "Comparison": right_counts[rule, cwe], "Change": right_counts[rule, cwe] - left_counts[rule, cwe]}
                    for rule, cwe in sorted(left_counts.keys() | right_counts.keys())
                ], "Neither analysis produced findings.")
                _table([
                    {"Measure": "Analysis time (s)", "Baseline": left.get("elapsed_seconds"), "Comparison": right.get("elapsed_seconds")},
                    {"Measure": "Rejected AI claims", "Baseline": len(left.get("rejected_findings", [])), "Comparison": len(right.get("rejected_findings", []))},
                ])

    with eventora_tab:
        _eventora_comparison(history)

    with validation_tab:
        completed_ai = [entry for entry in history if entry["mode"] == "ai"]
        if not completed_ai:
            st.info("Complete an AI-assisted analysis to compare proposed findings with validated evidence.")
            return
        index = st.selectbox("AI-assisted analysis", range(len(completed_ai)), format_func=lambda i: _entry_label(completed_ai[i]))
        result = _saved_result(completed_ai[index]["id"])
        if result is None:
            return
        proposed = result.get("ai_findings", [])
        validated = result.get("accepted_ai_findings", [])
        rejected = result.get("rejected_findings", [])
        before, after, unsupported = st.columns(3)
        before.metric("Proposed", len(proposed))
        after.metric("Retained", len(validated))
        unsupported.metric("Rejected", len(rejected))
        st.subheader("Before validation")
        _table(_row_data(proposed, {"rule_id": "Rule", "evidence_ids": "Claimed evidence IDs", "rationale": "Model rationale"}))
        st.subheader("Retained after validation")
        _table(_row_data(validated, {
            "rule_id": "Rule", "title": "Finding", "classification": "Classification",
            "confidence": "Confidence", "target": "Evidence target", "also_detected_locally": "Also detected locally",
        }))
        duplicate_claims = result.get("duplicate_ai_claims", 0)
        if duplicate_claims:
            st.text(f"Duplicate AI claims removed  {duplicate_claims}")
        if rejected:
            st.subheader("Unsupported claims")
            _table(_row_data(rejected, {"rule_id": "Rule", "title": "Claim", "reason": "Validation reason"}))


def _report(result: dict) -> None:
    st.title("Security report")
    metadata = result.get("metadata", {})
    findings = result.get("findings", [])
    st.text(str(metadata.get("filename") or "Unknown file"))
    st.caption(f"{_mode_name(result['mode'])} · {len(findings)} findings to review")
    st.caption("The PDF is built locally from this saved run. Codex runs only during an opted-in AI analysis.")
    if result.get("report_explanations"):
        st.caption(result["report_explanations"])
    left, right, code_column = st.columns(3)
    with left:
        try:
            pdf = make_pdf(result)
        except (OSError, RuntimeError, ValueError) as exc:
            st.error("PDF generation failed.")
            st.code(redact_text(str(exc)), language=None)
        else:
            st.download_button("Download PDF", pdf, f"{APP_SLUG}-assessment.pdf", "application/pdf", type="primary", on_click="ignore")
    with right:
        try:
            json_report = make_json(result)
        except (OSError, TypeError, ValueError) as exc:
            st.error("JSON generation failed.")
            st.code(redact_text(str(exc)), language=None)
        else:
            st.download_button("Download JSON", json_report, f"{APP_SLUG}-results.json", "application/json", on_click="ignore")
    with code_column:
        code_zip = make_code_zip(result)
        st.download_button("Export recovered code", code_zip or b"", f"{APP_SLUG}-recovered-code.zip", "application/zip",
                           disabled=code_zip is None, on_click="ignore",
                           help="Every code body saved by the decompiler." if code_zip else "This run saved no decompiled code.")
    if findings:
        st.button("Review findings", on_click=_goto, args=("Vulnerability Dashboard",))
    with st.expander("Methods, tools, and coverage"):
        _plain("SHA-256", metadata.get("sha256"))
        _plain("Methodology", result.get("methodology"))
        _table([{"Tool": label, "Version": version} for label, version in display_tools(result.get("tools", {})).items()])
        if result.get("mode") == "ai":
            session = result.get("codex_session") or {}
            _plain("Requested Codex model", session.get("requested_model") or "Codex default")
            st.caption("Codex review tokens")
            _table([{"Type": key.replace("_", " ").capitalize(), "Tokens": count}
                    for key, count in session.get("token_usage", {}).items()], "Review token counts are unavailable for this run.")
        if result.get("report_explanation_error"):
            _plain("Codex explanation status", result["report_explanation_error"])
        for limitation in result.get("limitations", []):
            st.text(str(limitation))


def _app() -> None:
    st.set_page_config(page_title=APP_NAME, layout="wide", initial_sidebar_state="expanded")
    st.markdown(f"<style>{(ROOT / 'assets' / f'{APP_SLUG}.css').read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)
    state = st.session_state
    if "unsaved_runs" not in state:
        state.unsaved_runs = {}
    if "next_page" in state:
        state.page = state.pop("next_page")
    if "next_analysis" in state:
        state.analysis_choice = state.pop("next_analysis")

    history = _history()
    usable = [entry for entry in history if entry["has_result"]]
    selected = None
    with st.sidebar:
        st.markdown(f'<div class="brand"><span class="brand-mark" aria-hidden="true">O</span><span class="brand-name">{APP_NAME}</span></div>', unsafe_allow_html=True)
        page = st.radio("Workspace navigation", PAGES, key="page", label_visibility="collapsed")
        if usable:
            entries = {entry["id"]: entry for entry in usable}
            if state.get("analysis_choice") not in entries:
                state.analysis_choice = usable[0]["id"]
            selected = st.selectbox(
                "Active analysis", list(entries), index=None, key="analysis_choice",
                format_func=lambda key: _entry_label(entries[key]),
            )

    job = state.get("job")
    if job is not None and job.status == "Running" and page != "Live Analysis":
        _running_activity(job, full=False)

    if page == "Overview":
        _overview(_availability())
    elif page == "New Analysis":
        _new_analysis(_availability(), job, history)
    elif page == "Saved Runs":
        _saved_runs(history)
    elif page == "Live Analysis":
        _live_analysis(job)
    elif page == "Comparison":
        _comparison(usable)
    elif selected is None:
        st.title(page)
        st.info("Complete an analysis to open this view.")
        st.button("Open new analysis", on_click=_goto, args=("New Analysis",))
    else:
        result = _saved_result(selected)
        if result is None:
            st.button("Open saved runs", on_click=_goto, args=("Saved Runs",))
            return
        if result.get("complete") is False:
            st.warning("Partial inspection. See the analysis limitations for the evidence that was unavailable.")
        {"Reverse Engineering Explorer": _explorer, "Vulnerability Dashboard": _vulnerabilities, "Security Report": _report}[page](result)


if __name__ == "__main__":
    _app()
