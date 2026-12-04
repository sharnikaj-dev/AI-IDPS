"""Sanity checks for evaluation artifacts produced by ml/train.py."""

import json
import os
import sys
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from db import METRICS_FILE  # noqa: E402


class MetricsConsistencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(METRICS_FILE):
            raise unittest.SkipTest("metrics.json not found; run python ml/train.py")
        with open(METRICS_FILE, "r", encoding="utf-8") as handle:
            cls.metrics = json.load(handle)

    def _assert_metric_row_valid(self, row):
        for key in ("accuracy", "precision", "recall", "f1_score", "false_positive_rate"):
            value = float(row[key])
            self.assertGreaterEqual(value, 0.0)
            self.assertLessEqual(value, 1.0)

    def test_three_models_and_selected_model(self):
        algorithms = [row["algorithm"] for row in self.metrics["models"]]
        self.assertEqual(
            set(algorithms), {"Decision Tree", "Random Forest", "XGBoost"}
        )
        self.assertEqual(self.metrics["selected_model"], "Random Forest")
        for row in self.metrics["models"]:
            self._assert_metric_row_valid(row)

    def test_confusion_matrix_matches_record_count(self):
        matrix = self.metrics["confusion_matrix"]
        self.assertEqual(len(matrix), 5)
        self.assertEqual(sum(sum(row) for row in matrix), self.metrics["test_records"])

    def test_independent_test_evaluation_is_present_and_consistent(self):
        independent = self.metrics["independent_test"]
        self.assertTrue(independent["records"] > 0)
        self.assertEqual(
            {row["algorithm"] for row in independent["models"]},
            {"Decision Tree", "Random Forest", "XGBoost"},
        )
        for row in independent["models"]:
            self._assert_metric_row_valid(row)
        matrix = independent["confusion_matrix"]
        self.assertEqual(sum(sum(row) for row in matrix), independent["records"])

    def test_labels_and_feature_importance(self):
        self.assertEqual(
            self.metrics["labels"], ["Normal", "DoS", "Probe", "R2L", "U2R"]
        )
        self.assertEqual(len(self.metrics["top_features"]), 10)
        importances = [item["importance"] for item in self.metrics["top_features"]]
        self.assertEqual(importances, sorted(importances, reverse=True))


if __name__ == "__main__":
    unittest.main()
