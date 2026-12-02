import json
from pathlib import Path
from unittest import TestCase

from engines.php_engine import PhpError, _collect_findings, php_status
from workflow import analyze

SAMPLES = Path(__file__).resolve().parents[1] / "samples/php"


class PhpTests(TestCase):
    def test_bound_and_redact_credential_source_evidence(self):
        data = {"results": [{"check_id": "PHP001", "start": {"line": 2}, "end": {"line": 2}}]}
        source = "<?php\n$password = 'placeholder-for-unit-test';\n"
        findings, _ = _collect_findings(json.dumps(data), source)
        self.assertEqual(findings[0]["cwe"], "CWE-798")
        self.assertEqual(findings[0]["source_line"], 2)
        self.assertNotIn("placeholder-for-unit-test", json.dumps(findings))
        data["results"][0]["end"]["line"] = 500
        with self.assertRaises(PhpError):
            _collect_findings(json.dumps(data), source)

    def test_actual_local_semgrep_rules(self):
        status = php_status()
        if not status["available"]:
            self.skipTest(status["detail"])
        vulnerable = analyze(SAMPLES / "vulnerable.php")
        self.assertEqual(vulnerable["analysis_kind"], "php")
        self.assertEqual({item["rule_id"] for item in vulnerable["findings"]}, {"PHP001", "PHP002", "PHP003", "PHP004"})
        self.assertEqual(sum(item["rule_id"] == "PHP002" for item in vulnerable["findings"]), 2)
        for variant in ("corrected", "negative"):
            self.assertEqual(analyze(SAMPLES / f"{variant}.php")["findings"], [])
