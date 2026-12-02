import json
from unittest import TestCase

from security import ai_evidence_index, parse_ai_output, run_rules, validate_ai_findings
from security.risk_assessment import risk_score


def educational_evidence():
    """Small hand-constructed evidence records for rules and validator unit tests."""
    return {
        "metadata": {"mitigations": {"nx": "present", "aslr": "missing", "cfg": "unavailable"}},
        "functions": [
            {"entry": "1000", "name": "verify_password",
             "calls": [{"site": "1010", "target": "7000", "name": "strcmp"}]},
            {"entry": "2000", "name": "copy_user_input",
             "pseudocode": "void copy(char *param_1) { char local_20[16]; strcpy(local_20, param_1); }",
             "calls": [{"site": "2010", "target": "7100", "name": "strcpy"}]},
            {"entry": "3000", "name": "hash_password_md5",
             "calls": [{"site": "3010", "target": "7200", "name": "MD5"}]},
            {"entry": "4000", "name": "make_session_token",
             "calls": [{"site": "4010", "target": "7300", "name": "rand"}]},
            {"entry": "5000", "name": "roll_dice",
             "calls": [{"site": "5010", "target": "7300", "name": "rand"}]},
            {"entry": "6000", "name": "print_demo_notes",
             "calls": [{"site": "6010", "target": "7400", "name": "puts"}]},
            {"entry": "6100", "name": "copy_fixed_label",
             "pseudocode": 'void copy(void) { char local_20[16]; strcpy(local_20, "label"); }',
             "calls": [{"site": "6110", "target": "7100", "name": "strcpy"}]},
        ],
        "strings": [
            {"address": "8100", "text": "password=classroom_dummy_42",
             "references": [{"from": "1008", "entry": "1000", "function": "verify_password"}]},
            {"address": "8200", "text": "private_api_key=demo-00000000-CLASSROOM-SYNTHETIC",
             "references": [{"from": "6008", "entry": "6000", "function": "print_demo_notes"}]},
            {"address": "8300", "text": "MD5 appears in documentation only",
             "references": [{"from": "6018", "entry": "6000", "function": "print_demo_notes"}]},
            {"address": "8400", "text": "password=unused_example_label",
             "references": [{"from": "6028", "entry": "6000", "function": "print_demo_notes"}]},
        ],
    }


class SecurityRuleTests(TestCase):
    def test_all_six_rules_use_context_and_preserve_classification(self):
        findings = run_rules(educational_evidence())
        by_rule = {item["rule_id"]: item for item in findings}
        self.assertEqual(set(by_rule), {f"R{number:03}" for number in range(1, 7)})
        self.assertEqual(len(findings), 6)
        self.assertEqual(by_rule["R002"]["classification"], "Potential vulnerability")
        self.assertEqual(by_rule["R005"]["classification"], "Evidence-supported observation")
        self.assertEqual(by_rule["R003"]["cwe"], "CWE-327")
        self.assertTrue(all(item["remediation"] and item["limitations"] for item in findings))
        self.assertNotIn("classroom_dummy_42", json.dumps(findings))
        self.assertNotIn("CLASSROOM-SYNTHETIC", json.dumps(findings))

    def test_imports_unreferenced_strings_and_unknown_mitigations_are_insufficient(self):
        result = run_rules({
            "metadata": {"imports": [{"name": "strcpy"}, {"name": "rand"}],
                         "mitigations": {"nx": "unavailable"}},
            "strings": [{"address": "1234", "text": "password=classroom_dummy_42"}],
        })
        self.assertEqual(result, [])

    def test_ai_validation_rejects_fabricated_and_irrelevant_anchors(self):
        evidence = educational_evidence()
        findings = run_rules(evidence)
        credential = next(item for item in findings if item["rule_id"] == "R001")
        valid_ids = [item["id"] for item in credential["evidence"]]
        sanitized_index = ai_evidence_index(evidence)
        self.assertTrue(set(valid_ids) <= sanitized_index.keys())
        self.assertNotIn("classroom_dummy_42", json.dumps(sanitized_index))
        supported = {"rule_id": "R001", "evidence_ids": valid_ids, "rationale": "Referenced credential pattern"}
        wrong_context = {"rule_id": "R004", "evidence_ids": ["mitigation:aslr"], "rationale": "Wrong context"}
        missing_anchor = {"rule_id": "R005", "evidence_ids": ["mitigation:unknown"], "rationale": "Fabricated anchor"}
        result = validate_ai_findings([supported, wrong_context, missing_anchor, supported], evidence, findings)
        self.assertEqual(result["before_count"], 4)
        self.assertEqual(result["duplicate_count"], 1)
        self.assertEqual(len(result["accepted"]), 1)
        self.assertTrue(result["accepted"][0]["also_detected_locally"])
        self.assertEqual(len(result["rejected"]), 2)
        self.assertTrue(all(item["classification"] == "Unsupported AI claim" for item in result["rejected"]))

    def test_structured_evidence_parser_rejects_unshaped_responses(self):
        self.assertEqual(parse_ai_output('{"claims":[]}'), [])
        for data in ("not valid JSON", "[]", '{"claims":[],"extra":true}', '{"claims":{}}'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_ai_output(data)

    def test_risk_score_increases_with_evidence_strength_and_confidence(self):
        uncertain = risk_score("medium", "low", "weak", "medium")
        supported = risk_score("medium", "high", "strong", "medium")
        self.assertLess(uncertain, supported)
        self.assertEqual(risk_score("high", "high", "strong", "high"), 100)
