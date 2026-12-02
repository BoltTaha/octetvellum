from unittest import TestCase

from evaluate import summarize


class EvaluationTests(TestCase):
    def test_rule_level_summary_uses_the_same_cohort(self):
        labels = [
            {"id": "classroom-positive", "expected_rules": ["R001", "R002", "R003"]},
            {"id": "classroom-negative", "expected_rules": []},
        ]
        predicted = {"classroom-positive": {"R001", "R002"}, "classroom-negative": {"R004"}}
        result = summarize(labels, predicted)
        self.assertEqual((result["tp"], result["fp"], result["fn"]), (2, 1, 1))
        self.assertAlmostEqual(result["precision"], 2/3)
        self.assertAlmostEqual(result["recall"], 2/3)
        self.assertAlmostEqual(result["f1"], 2/3)

    def test_empty_denominators_remain_undefined(self):
        result = summarize([{"id": "fixture", "expected_rules": []}], {"fixture": set()})
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["recall"])
        self.assertIsNone(result["f1"])
