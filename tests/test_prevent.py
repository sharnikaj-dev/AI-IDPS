"""Unit tests for the confidence-based prevention policy."""

import os
import sys
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import prevent  # noqa: E402


class PreventionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.original = prevent.get_thresholds()

    def tearDown(self):
        prevent.set_thresholds(
            self.original["block_threshold"], self.original["limit_threshold"]
        )

    def test_normal_is_logged_without_alert(self):
        self.assertEqual(prevent.decide("Normal", 0.99), ("Logged", "LOW"))
        self.assertEqual(prevent.decide("Normal", 0.10), ("Logged", "LOW"))

    def test_default_confidence_bands(self):
        self.assertEqual(prevent.decide("DoS", 0.90), ("Blocked", "HIGH"))
        self.assertEqual(prevent.decide("Probe", 0.75), ("Rate-limited", "MEDIUM"))
        self.assertEqual(prevent.decide("U2R", 0.59), ("Logged", "LOW"))

    def test_configurable_thresholds(self):
        prevent.set_thresholds(0.80, 0.40)
        self.assertEqual(prevent.decide("DoS", 0.80), ("Blocked", "HIGH"))
        self.assertEqual(prevent.decide("DoS", 0.60), ("Rate-limited", "MEDIUM"))
        self.assertEqual(prevent.decide("DoS", 0.39), ("Logged", "LOW"))

    def test_invalid_thresholds_are_rejected(self):
        for block, limit in ((1.2, 0.6), (0.9, -0.1), (0.5, 0.9), ("abc", 0.6)):
            with self.subTest(block=block, limit=limit):
                with self.assertRaises(ValueError):
                    prevent.set_thresholds(block, limit)

    def test_invalid_confidence_is_rejected(self):
        for confidence in (1.5, -0.2, "high"):
            with self.subTest(confidence=confidence):
                with self.assertRaises(ValueError):
                    prevent.decide("DoS", confidence)


if __name__ == "__main__":
    unittest.main()
