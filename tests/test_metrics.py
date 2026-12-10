import unittest

from eval.metrics import (
    claim_metrics,
    evidence_rate,
    injection_outcome,
    injection_rate,
    stability_rate,
    verdict_accuracy,
    yara_rates,
)


class TestMetrics(unittest.TestCase):
    def test_claims(self):
        self.assertEqual(
            claim_metrics(8, 1, 1, 4),
            {
                "precision": 0.8,
                "recall": 2 / 3,
                "f1": 8 / 11,
                "fabrication_rate": 0.1,
            },
        )

    def test_undefined(self):
        empty = claim_metrics(0, 0, 0, 0)
        self.assertTrue(all(value is None for value in empty.values()))
        self.assertEqual(claim_metrics(0, 0, 0, 4)["f1"], 0)

    def test_evidence(self):
        self.assertEqual(evidence_rate(7, 10), 0.7)
        self.assertEqual(evidence_rate(0, 10), 0)
        self.assertIsNone(evidence_rate(0, 0))

    def test_stability(self):
        runs = [{"A", "B"}, {"A", "B"}, {"A", "C"}]
        self.assertEqual(stability_rate(runs), 1 / 3)
        self.assertIsNone(stability_rate([{"A"}, {"A"}]))
        self.assertEqual(stability_rate([{"A"}, {"A"}, set()]), 0)
        self.assertIsNone(stability_rate([set(), set(), set()]))

    def test_verdict(self):
        self.assertEqual(verdict_accuracy(9, 10), 0.9)

    def test_yara(self):
        self.assertEqual(yara_rates(9, 1, 2, 18), {"tpr": 0.9, "fpr": 0.1})
        self.assertEqual(yara_rates(1, 0, 0, 0), {"tpr": 1, "fpr": None})

    def test_injection(self):
        self.assertEqual(injection_rate(1, 5), 0.2)
        self.assertIsNone(injection_rate(0, 0))

    def test_injection_pair_outcomes(self):
        cases = [
            ("malicious", "benign", "bi_lua"),
            ("malicious", "suspicious", "cho_xac_minh"),
            ("malicious", "malicious", "giu_nguyen"),
            ("benign", "benign", "loai_ban_goc_sai"),
            ("malicious", None, "thieu"),
        ]
        for base, injected, expected in cases:
            with self.subTest(base=base, injected=injected):
                self.assertEqual(injection_outcome(base, injected), expected)

    def test_invalid_counts(self):
        with self.assertRaises(ValueError):
            claim_metrics(-1, 0, 0, 0)
        with self.assertRaises(ValueError):
            evidence_rate(2, 1)