import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import patch

import pytest

from engines.codex_engine import CodexError, codex_status, investigate, parse_codex_output, write_report_explanations
from engines.ghidra_engine import ghidra_status
from engines.jadx_engine import jadx_status
from engines.rea_engine import REA_TOOL_NAME, mcp_server_command, rea_android_available, rea_available, rea_failure, rea_tool_used
from project_identity import project_setting
from workflow import DemoError, _explain_report, analyze

SAMPLES = Path(__file__).resolve().parents[1] / "samples/bin"


def fixture(name):
    path = SAMPLES / name
    if path.is_file() or not name.endswith(".exe"):
        return path
    return SAMPLES / "supplemental" / name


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


class AnalysisWorkflowTests(TestCase):
    def test_actual_metadata_diagnostic_has_real_logs_and_is_marked_incomplete(self):
        sample = fixture("vulnerable.elf")
        if not sample.is_file():
            self.skipTest("Build classroom fixtures with ./samples/build.sh elf.")
        log = []
        result = analyze(sample, metadata_only=True, on_log=lambda stage, message: log.append((stage, message)),
                         display_name="../../classroom<script>.elf")
        self.assertEqual(result["metadata"]["filename"], "classroom_script_.elf")
        self.assertFalse(result["complete"])
        self.assertEqual(result["evidence"]["functions"], [])
        self.assertEqual({item["rule_id"] for item in result["findings"]}, {"R005"})
        phases = [stage for stage, _ in log]
        self.assertEqual(phases[0], "File validation")
        self.assertEqual(phases[-1], "Report generation")
        self.assertNotIn("Reverse engineering", phases)

    def test_cancelled_job_does_not_start_analysis(self):
        cancel = Event()
        cancel.set()
        with self.assertRaisesRegex(DemoError, "cancelled"):
            analyze(fixture("vulnerable.elf"), cancel=cancel)

    def test_ai_requires_explicit_consent(self):
        with self.assertRaisesRegex(DemoError, "consent"):
            analyze(fixture("vulnerable.elf"), mode="ai")

    def test_ai_rejects_a_binary_outside_the_current_classroom_manifest(self):
        sample = fixture("vulnerable.elf")
        if not sample.is_file():
            self.skipTest("Build classroom fixtures with ./samples/build.sh elf.")
        with TemporaryDirectory() as directory:
            modified = Path(directory) / "different.elf"
            modified.write_bytes(sample.read_bytes() + b"additional classroom bytes")
            with self.assertRaisesRegex(DemoError, "project-built classroom fixtures"):
                analyze(modified, mode="ai", consent=True)

    def test_real_ghidra_elf_workflow(self):
        self._check_local("vulnerable.elf", "ELF")

    def test_real_ghidra_pe_workflow_and_corrected_comparison(self):
        vulnerable = self._check_local("vulnerable.exe", "PE")
        corrected = self._check_local("corrected.exe", "PE", vulnerable=False)
        self.assertEqual(corrected["metadata"]["mitigations"]["aslr"], "present")
        self.assertEqual(vulnerable["metadata"]["mitigations"]["aslr"], "missing")
        self.assertGreater(len(vulnerable["findings"]), len(corrected["findings"]))

    def _check_local(self, name, file_format, vulnerable=True):
        path = fixture(name)
        if not path.is_file():
            self.skipTest(f"The required sample {name} is missing. Build the classroom fixtures.")
        status = ghidra_status()
        if not status["available"]:
            self.skipTest(status["detail"])
        result = analyze(path)
        self.assertTrue(result["complete"])
        self.assertEqual(result["metadata"]["format"], file_format)
        self.assertTrue(any(function.get("pseudocode") for function in result["evidence"]["functions"]))
        self.assertTrue(any(function.get("instructions") for function in result["evidence"]["functions"]))
        if vulnerable:
            self.assertTrue({"R001", "R003", "R004", "R005", "R006"} <=
                            {item["rule_id"] for item in result["findings"]})
        return result


class ReaAndCodexIntegrationTests(TestCase):
    def _staged(self, workspace):
        source = fixture("vulnerable.elf")
        if not source.is_file():
            self.skipTest("Build classroom fixtures with ./samples/build.sh elf.")
        staged = workspace / "sample.elf"
        staged.write_bytes(source.read_bytes())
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

    def test_actual_rea_ghidra_provider(self):
        ready, detail = rea_available()
        if not ready:
            self.skipTest(detail)
        with TemporaryDirectory() as directory:
            job = Path(directory)
            replies = mcp_messages(mcp_server_command(self._staged(job), job), [
                {"method": "tools/call", "params": {"name": REA_TOOL_NAME, "arguments": {}}},
            ], timeout=180)
            self.assertTrue(rea_tool_used(job), rea_failure(job))
            self.assertGreater(replies[0]["result"]["structuredContent"]["procedure_address_count"], 0)

    def test_codex_structured_output_contract(self):
        claim = {"rule_id": "R005", "evidence_ids": ["mitigation:aslr"], "rationale": "Flag absent"}
        self.assertEqual(parse_codex_output(json.dumps({"claims": [claim]})), [claim])
        for bad_claim in ({**claim, "rule_id": "R999"}, {**claim, "evidence_ids": []},
                          {**claim, "evidence_ids": ["same", "same"]}):
            with self.subTest(bad_claim=bad_claim), self.assertRaises(CodexError):
                parse_codex_output(json.dumps({"claims": [bad_claim]}))

    def test_actual_rea_android_provider(self):
        source = SAMPLES.parent / "downloads/ApiDemos-debug.apk"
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
            self.assertTrue(rea_tool_used(job, android=True), rea_failure(job))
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
                _, session = investigate(job / "sample.exe", job, {}, on_log=lambda _: None)
        self.assertEqual(session["requested_model"], "gpt-example")
        self.assertEqual(session["token_usage"], {"input_tokens": 24, "output_tokens": 8, "cached_input_tokens": 0})

    def test_live_cloud_assisted_educational_analysis(self):
        reasons = []
        if not (ghidra := ghidra_status())["available"]:
            reasons.append(ghidra["detail"])
        ready, detail = rea_available()
        if not ready:
            reasons.append(detail)
        if not (codex := codex_status())["available"]:
            reasons.append(codex["detail"])
        if project_setting("TEST_CLOUD") != "1":
            reasons.append("Explicit classroom cloud consent is required to set OCTETVELLUM_TEST_CLOUD=1.")
        if reasons:
            self.skipTest(" ".join(reasons))
        sample = fixture("vulnerable.exe")
        if not sample.is_file():
            self.skipTest("Build the educational PE fixture before cloud integration testing.")
        result = analyze(sample, mode="ai", consent=True)
        self.assertTrue(result["complete"])
        self.assertTrue(result["codex_session"]["rea_tool_verified"])
        self.assertEqual(len(result["ai_findings"]), len(result["accepted_ai_findings"])
                         + len(result["rejected_findings"]) + result["duplicate_ai_claims"])
