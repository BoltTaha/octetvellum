import time
from io import BytesIO
from pathlib import Path
from queue import Empty
from unittest.mock import patch
from zipfile import ZipFile

import pytest
import streamlit as st
from streamlit.proto.Common_pb2 import FileURLs
from streamlit.runtime.uploaded_file_manager import UploadedFile, UploadedFileRec
from streamlit.testing.v1 import AppTest

from engines.ghidra_engine import ghidra_status
import run_history
from run_history import list_runs, load_result
from test_apk import apk_bytes

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolated_history(tmp_path, monkeypatch):
    monkeypatch.setenv("OCTETVELLUM_HISTORY_DIR", str(tmp_path / "history"))


def analyze_upload(filename, content, *, local_only=False, expected_status="Completed"):
    payload = UploadedFile(UploadedFileRec("fixture", filename, "application/octet-stream", content), FileURLs())
    with patch.object(st, "file_uploader", return_value=payload) as uploader:
        app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=10).run()
        app.button(key="hero_new").click().run()
        assert uploader.call_args.kwargs["type"] == ["exe", "apk"]
        if local_only:
            assert [radio.options for radio in app.radio if radio.label == "Analysis mode"] == [["Local static analysis"]]
        assert next(button for button in app.button if button.label == "Start analysis").disabled
        app.checkbox[0].check().run()
        next(button for button in app.button if button.label == "Start analysis").click().run()
        job = app.session_state["job"]
        if job.status == "Running":
            deadline = time.monotonic() + 120
            events = []
            try:
                while not events or events[-1][0] == "log":
                    events.append(job.messages.get(timeout=max(0, deadline - time.monotonic())))
            except Empty:
                job.cancel.set()
                pytest.fail("The uploaded fixture did not finish analysis within 120 seconds.")
            for event in events:
                job.messages.put(event)

            # Start from the next page so AppTest does not resend widgets removed by st.rerun().
            app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=10)
            app.session_state["job"] = job
            app.session_state["page"] = "Live Analysis"
            app.run()
        assert job.status == expected_status, job.error or str(job.events)
        return app, load_result(job.id)


def assert_report_controls(app):
    app.sidebar.radio(key="page").set_value("Security Report").run()
    assert not app.exception
    assert {button.proto.label for button in app.get("download_button")} == {
        "Download PDF", "Download JSON", "Export recovered code",
    }


def test_dashboard_runs_real_local_analysis_from_upload():
    status = ghidra_status()
    if not status["available"]:
        pytest.skip(status["detail"])
    sample = ROOT / "samples/bin/vulnerable.exe"
    if not sample.is_file():
        pytest.skip("Build the MinGW classroom fixture with ./samples/build.sh mingw.")
    # Pad the classroom PE past both previous limits without changing its code.
    upload_size = 24 * 1024 * 1024
    content = sample.read_bytes().ljust(upload_size, b"\0")
    app, result = analyze_upload(sample.name, content)
    assert result["metadata"]["size"] == upload_size
    assert {item["rule_id"] for item in result["findings"]} == {f"R{number:03d}" for number in range(1, 7)}
    assert any(fn["pseudocode"] and fn["instructions"] for fn in result["evidence"]["functions"])
    next(button for button in app.button if button.label == "Open evidence explorer").click().run()
    assert app.title[0].value == "Reverse engineering explorer"
    assert any(element.label == "How this EXE was checked" for element in app.expander)
    count = len(result["evidence"]["functions"])
    assert any(f"Ghidra identified {count} functions" in element.value for element in app.caption)
    app.sidebar.radio(key="page").set_value("Vulnerability Dashboard").run()
    assert any(element.label == "Rule coverage" for element in app.expander)
    assert any("strcpy(" in element.value for element in app.code)
    next(button for button in app.button if button.label == "Open recovered code").click().run()
    assert app.title[0].value == "Reverse engineering explorer"
    assert any(code.proto.language == "c" for code in app.get("code"))
    assert_report_controls(app)
    assert any("Codex runs only during an opted-in AI analysis" in element.value for element in app.caption)


def test_dashboard_runs_local_apk_manifest_analysis_from_upload():
    app, result = analyze_upload("classroom.apk", apk_bytes(), local_only=True)
    assert {finding["rule_id"] for finding in result["findings"]} == {"APK001", "APK002", "APK003", "APK004"}
    next(button for button in app.button if button.label == "Open evidence explorer").click().run()
    assert {tab.label for tab in app.tabs} == {"Permissions", "Components", "Recovered code", "Package contents"}
    assert "android.permission.INTERNET" in str(app.dataframe[0].value)
    assert_report_controls(app)


def test_dashboard_recovers_code_from_larger_owasp_apk_upload():
    from engines.jadx_engine import jadx_status

    readiness = jadx_status()
    sample = ROOT / "samples/downloads/owasp-playground.apk"
    if not readiness["available"] or not sample.is_file():
        pytest.skip("Install the pinned JADX engine and download the OWASP classroom APK first.")
    content = BytesIO(sample.read_bytes())
    with ZipFile(content, "a") as archive:
        archive.writestr("assets/test-padding.bin", bytes(32 * 1024 ** 2 - sample.stat().st_size))
    app, result = analyze_upload(sample.name, content.getvalue(), local_only=True)
    assert result["metadata"]["size"] > 32 * 1024 ** 2
    evidence = result["evidence"]
    assert result["complete"], result["limitations"]
    assert evidence["classes"] and evidence["permission_references"]
    next(button for button in app.button if button.label == "Open evidence explorer").click().run()
    assert any(element.label == "Android class" for element in app.selectbox)
    assert any(element.proto.language == "java" for element in app.get("code"))
    assert_report_controls(app)


def test_saved_runs_reopen_in_fresh_session_without_analysis():
    first_bytes = apk_bytes()
    analyze_upload("first.apk", first_bytes, local_only=True)
    analyze_upload("second.apk", apk_bytes(risky=False), local_only=True)
    analyze_upload("failed.apk", b"PK\x03\x04invalid", local_only=True, expected_status="Failed")
    runs = list_runs()
    assert [(run["filename"], run["status"]) for run in runs] == [
        ("failed.apk", "Failed"), ("second.apk", "Partial"), ("first.apk", "Partial"),
    ]

    with patch("workflow.analyze", side_effect=AssertionError("A saved run must not start an analysis")) as analyzer:
        fresh = AppTest.from_file(str(ROOT / "app.py"), default_timeout=10).run()
        fresh.button(key="hero_saved").click().run()
        assert not fresh.exception
        assert "failed.apk" in str(fresh.dataframe[0].value)
        assert not any(button.label == "Open evidence" for button in fresh.button)
        fresh.text_input(key="saved_search").set_value(runs[-1]["sha256"]).run()
        assert "first.apk" in str(fresh.dataframe[0].value)
        assert "second.apk" not in str(fresh.dataframe[0].value)
        next(button for button in fresh.button if button.label == "Open evidence").click().run()
        assert "android.permission.INTERNET" in str(fresh.dataframe[0].value)
        assert_report_controls(fresh)
        fresh.sidebar.radio(key="page").set_value("Comparison").run()
        assert any("APK001" in str(item.value) for item in fresh.dataframe)
        payload = UploadedFile(UploadedFileRec("earlier", "first.apk", "application/octet-stream", first_bytes), FileURLs())
        with patch.object(st, "file_uploader", return_value=payload):
            fresh.sidebar.radio(key="page").set_value("New Analysis").run()
            next(button for button in fresh.button if button.label == "Open previous runs for this file").click().run()
        assert fresh.text_input(key="saved_search").value == runs[-1]["sha256"]
        analyzer.assert_not_called()


def test_rebranded_dashboard_opens_legacy_history(tmp_path, monkeypatch):
    legacy = tmp_path / ".reversai"
    monkeypatch.setenv("OCTETVELLUM_HISTORY_DIR", str(legacy))
    analyze_upload("legacy.apk", apk_bytes(), local_only=True)
    monkeypatch.delenv("OCTETVELLUM_HISTORY_DIR")
    monkeypatch.delenv("REVERSAI_HISTORY_DIR", raising=False)
    monkeypatch.setattr(run_history, "ROOT", tmp_path)

    fresh = AppTest.from_file(str(ROOT / "app.py")).run()
    assert any("<h1>OctetVellum</h1>" in element.value for element in fresh.markdown)
    fresh.button(key="hero_saved").click().run()
    assert "legacy.apk" in str(fresh.dataframe[0].value)
    next(button for button in fresh.button if button.label == "Open evidence").click().run()
    assert "android.permission.INTERNET" in str(fresh.dataframe[0].value)
    assert not (tmp_path / ".octetvellum").exists()
