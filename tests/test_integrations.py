import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import patch

import pytest

from engines.codex_engine import CodexError, codex_status, investigate, parse_codex_output
from engines.jadx_engine import jadx_status
from engines.rea_engine import REA_TOOL_NAME, mcp_server_command, rea_android_available, rea_failure, rea_tool_used
from project_identity import project_setting
from test_apk import apk_bytes
from workflow import DemoError, _explain_report, analyze

SAMPLE = Path(__file__).resolve().parents[1] / "samples/downloads/ApiDemos-debug.apk"


def mcp_messages(argv, requests, timeout=10):
    messages = "".join(
        json.dumps({"jsonrpc": "2.0", "id": index, **request}) + "\n"
        for index, request in enumerate(requests, start=1)
    )
    process = subprocess.run(argv, input=messages, capture_output=True, text=True, check=True, timeout=timeout)
    return [json.loads(line) for line in process.stdout.splitlines()]


@pytest.mark.parametrize("invalid", [False, True])
def test_codex_explanation_pass_sends_only_facts_and_preserves_the_finding(monkeypatch, invalid):
    finding = {"rule_id": "APK004", "title": "Exported component", "confidence": "high",
               "explanation": "A manifest component is exported.", "severity": "low",
               "evidence": [{"component": "fixture.Demo", "detail": "untrusted raw code"}]}

    def run(argv, *, cwd, stdin, **kwargs):
        assert "--ephemeral" in argv and 'web_search="disabled"' in argv
        assert not any("mcp_servers" in argument for argument in argv)
        assert b"fixture.Demo" in stdin and b"untrusted raw code" not in stdin
        output = {"2" if invalid else "1": "Other apps can reach this component."}
        (cwd / "report.json").write_text(json.dumps(output), encoding="utf-8")
        return 0, "", ""

    monkeypatch.setattr("engines.codex_engine.run_tool", run)
    monkeypatch.setattr("engines.codex_engine._find_codex", lambda: "codex")
    monkeypatch.setattr("engines.codex_engine.codex_status", lambda: {"available": True})
    result = _explain_report({"findings": [finding], "elapsed_seconds": 1.0}, None, None)
    if invalid:
        assert result["findings"] == [finding]
        assert "unavailable" in result["report_explanations"]
    else:
        assert result["findings"] == [dict(finding, plain_language="Other apps can reach this component.")]
        assert "1 of 1" in result["report_explanations"]
    assert "plain_language" not in finding


def test_local_analysis_remains_available_without_codex(tmp_path, monkeypatch):
    sample = tmp_path / "sample.apk"
    sample.write_bytes(apk_bytes())
    monkeypatch.setenv("OCTETVELLUM_CODEX_BIN", "/missing/explicit-codex")
    assert analyze(sample)["mode"] == "local"


def test_cancelled_job_does_not_start_analysis(tmp_path):
    cancel = Event()
    cancel.set()
    with pytest.raises(DemoError, match="cancelled"):
        analyze(tmp_path / "sample.apk", cancel=cancel)


def test_ai_requires_consent_and_a_pinned_apk(tmp_path):
    sample = tmp_path / "other.apk"
    sample.write_bytes(apk_bytes())
    with pytest.raises(DemoError, match="consent"):
        analyze(sample, mode="ai")
    with pytest.raises(DemoError, match="pinned Appium"):
        analyze(sample, mode="ai", consent=True)


class ReaAndCodexIntegrationTests(TestCase):
    def _staged(self, workspace):
        staged = workspace / "sample.apk"
        staged.write_bytes(apk_bytes())
        staged.chmod(0o400)
        return staged

    def test_mcp_broker_discovers_only_the_fixed_read_only_tool(self):
        with TemporaryDirectory() as directory:
            job = Path(directory)
            command = mcp_server_command(self._staged(job), job)
            replies = mcp_messages(command, [
                {"method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"method": "tools/list"},
                {"method": "tools/call", "params": {"name": REA_TOOL_NAME, "arguments": {"path": "/tmp"}}},
            ])
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
        tools = replies[1]["result"]["tools"]
        self.assertEqual([item["name"] for item in tools], [REA_TOOL_NAME])
        self.assertTrue(tools[0]["annotations"]["readOnlyHint"])
        self.assertFalse(tools[0]["inputSchema"]["additionalProperties"])
        self.assertEqual(replies[2]["error"]["code"], -32602)

    def test_codex_structured_output_contract(self):
        claim = {"rule_id": "APK003", "evidence_ids": ["apk:backup"], "rationale": "Flag absent"}
        self.assertEqual(parse_codex_output(json.dumps({"claims": [claim]})), [claim])
        for bad_claim in ({**claim, "rule_id": "APK999"}, {**claim, "evidence_ids": []},
                          {**claim, "evidence_ids": ["same", "same"]}):
            with self.subTest(bad_claim=bad_claim), self.assertRaises(CodexError):
                parse_codex_output(json.dumps({"claims": [bad_claim]}))

    def test_actual_rea_android_provider(self):
        source = SAMPLE
        rea_ready, detail = rea_android_available()
        if not rea_ready or not jadx_status()["available"] or not source.is_file():
            self.skipTest(f"REA, pinned JADX and the Appium classroom APK are required. {detail}")
        with TemporaryDirectory() as directory:
            job = Path(directory)
            sample = job / "sample.apk"
            sample.write_bytes(source.read_bytes())
            sample.chmod(0o400)
            replies = mcp_messages(mcp_server_command(sample, job), [
                {"method": "tools/call", "params": {"name": REA_TOOL_NAME, "arguments": {}}},
            ], timeout=180)
            self.assertTrue(rea_tool_used(job), rea_failure(job))
            self.assertGreater(replies[0]["result"]["structuredContent"]["class_count"], 0)

    def test_codex_status_reports_missing_binary_without_credentials(self):
        with patch.dict(os.environ, {"OCTETVELLUM_CODEX_BIN": "", "REVERSAI_CODEX_BIN": "/missing/explicit-codex"}):
            status = codex_status()
        self.assertFalse(status["available"])
        self.assertIsNone(status["version"])

    def test_codex_records_selected_model_and_reported_token_counts(self):
        def complete_run(argv, *, cwd, on_stdout, **kwargs):
            self.assertEqual(argv[argv.index("--model") + 1], "gpt-example")
            self.assertIn('mcp_servers.octetvellum_rea.command="broker"', argv)
            event = {"type": "turn.completed", "usage": {
                "input_tokens": 24, "output_tokens": 8, "cached_input_tokens": 0,
                "reasoning_output_tokens": None, "unrecognized_count": 30,
            }}
            on_stdout(json.dumps(event))
            (cwd / "result.json").write_text('{"claims": []}', encoding="utf-8")
            return 0, "", ""

        with TemporaryDirectory() as directory:
            job = Path(directory)
            with (
                patch.dict(os.environ, {"OCTETVELLUM_CODEX_MODEL": "gpt-example", "REVERSAI_CODEX_MODEL": "legacy-model"}),
                patch("engines.codex_engine._find_codex", return_value="codex"),
                patch("engines.codex_engine.codex_status", return_value={"available": True, "version": "test"}),
                patch("engines.codex_engine.mcp_server_command", return_value=["broker"]),
                patch("engines.codex_engine.rea_tool_used", return_value=True),
                patch("engines.codex_engine.run_tool", side_effect=complete_run),
            ):
                _, session = investigate(job / "sample.apk", job, {}, on_log=lambda _: None)
        self.assertEqual(session["requested_model"], "gpt-example")
        self.assertEqual(session["token_usage"], {"input_tokens": 24, "output_tokens": 8, "cached_input_tokens": 0})

    def test_live_cloud_assisted_educational_analysis(self):
        reasons = []
        if not (jadx := jadx_status())["available"]:
            reasons.append(jadx["detail"])
        ready, detail = rea_android_available()
        if not ready:
            reasons.append(detail)
        if not (codex := codex_status())["available"]:
            reasons.append(codex["detail"])
        if project_setting("TEST_CLOUD") != "1":
            reasons.append("Explicit classroom cloud consent is required to set OCTETVELLUM_TEST_CLOUD=1.")
        if reasons:
            self.skipTest(" ".join(reasons))
        sample = SAMPLE
        if not sample.is_file():
            self.skipTest("Download the pinned Appium APK before cloud integration testing.")
        result = analyze(sample, mode="ai", consent=True)
        self.assertTrue(result["complete"])
        self.assertTrue(result["codex_session"]["rea_tool_verified"])
        self.assertEqual(len(result["ai_findings"]), len(result["accepted_ai_findings"])
                         + len(result["rejected_findings"]) + result["duplicate_ai_claims"])
