"""Workflow tests for the AI-IDPS Flask application."""

import atexit
import csv
import io
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ml.preprocess import CATEGORICAL_COLS, COLUMNS  # noqa: E402

# Configure an isolated database/dataset BEFORE importing the Flask app.
_TMP_DIR = tempfile.mkdtemp(prefix="ai-idps-tests-")
atexit.register(shutil.rmtree, _TMP_DIR, ignore_errors=True)
_TEST_DB = os.path.join(_TMP_DIR, "idps.db")
_TEST_DATA = os.path.join(_TMP_DIR, "KDDTest.txt")


def _write_tiny_dataset(path):
    numeric = [column for column in COLUMNS if column not in CATEGORICAL_COLS + ["label"]]
    base = {column: 0 for column in numeric}
    base.update(
        {
            "protocol_type": "tcp",
            "service": "http",
            "flag": "SF",
            "src_bytes": 100,
            "dst_bytes": 200,
            "difficulty": "1",
        }
    )
    cases = [
        ("normal", "http"),
        ("neptune", "telnet"),
        ("ipsweep", "private"),
        ("guess_passwd", "ftp"),
    ]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        for label, service in cases:
            row = dict(base)
            row["label"] = label
            row["service"] = service
            writer.writerow([row[column] for column in COLUMNS])


_write_tiny_dataset(_TEST_DATA)
os.environ["AI_IDPS_DB"] = _TEST_DB
os.environ["AI_IDPS_TEST_DATA"] = _TEST_DATA
os.environ["AI_IDPS_SECRET_KEY"] = "unit-test-secret-key-not-for-production"
os.environ["AI_IDPS_DISABLE_CSRF"] = "1"

import app as app_module  # noqa: E402
from db import DB_FILE  # noqa: E402


def reset_database():
    conn = sqlite3.connect(DB_FILE)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        for table in ("alerts", "traffic_logs", "blocked_ips", "model_info", "users"):
            conn.execute(f"DELETE FROM {table}")
        for table in ("alerts", "traffic_logs", "blocked_ips", "model_info", "users"):
            conn.execute(
                "DELETE FROM sqlite_sequence WHERE name = ?", (table,)
            )
        conn.commit()
    finally:
        conn.close()
    app_module.stream.update(
        {"data": None, "pos": 0, "total": 0, "running": False, "speed_ms": 1000, "batch_size": 5}
    )


class AppWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module.app.config.update(TESTING=True, CSRF_ENABLED=False)

    def setUp(self):
        reset_database()
        self.client = app_module.app.test_client()

    def register(self, email="analyst@example.com", password="analyst123"):
        return self.client.post(
            "/register",
            data={
                "username": "Test Analyst",
                "email": email,
                "password": password,
                "confirm_password": password,
            },
        )

    def login(self, email="analyst@example.com", password="analyst123"):
        return self.client.post(
            "/login", data={"email": email, "password": password}
        )

    def authenticated_client(self):
        self.register()
        self.login()
        return self.client

    def test_public_and_protected_routes(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/register").status_code, 200)
        self.assertEqual(self.client.get("/api/stats").status_code, 401)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_registration_validation_and_duplicate_email(self):
        response = self.client.post(
            "/register",
            data={
                "username": "A",
                "email": "bad@example.com",
                "password": "short",
                "confirm_password": "short",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"between 2 and 80", response.data)

        self.assertEqual(self.register().status_code, 302)
        duplicate = self.register()
        self.assertEqual(duplicate.status_code, 200)
        self.assertIn(b"already exists", duplicate.data)

    def test_login_logout_and_session_protection(self):
        self.register()
        wrong = self.login(password="wrong-password")
        self.assertEqual(wrong.status_code, 200)
        self.assertIn(b"Invalid email or password", wrong.data)

        self.assertEqual(self.login().status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.assertEqual(self.client.get("/api/stats").status_code, 200)
        self.assertEqual(self.client.post("/logout").status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_all_authenticated_pages_render(self):
        self.authenticated_client()
        for path in (
            "/dashboard",
            "/monitor",
            "/live",
            "/alerts",
            "/blocked",
            "/model",
            "/reports",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_replay_detection_prevention_and_dashboard_stats(self):
        self.authenticated_client()
        predictions = [
            ("Normal", 0.95),
            ("DoS", 0.95),
            ("Probe", 0.70),
            ("R2L", 0.50),
        ]
        with patch.object(app_module, "predict", side_effect=predictions):
            started = self.client.post(
                "/api/start", json={"reset": True, "batch_size": 4, "speed_ms": 250}
            )
            self.assertEqual(started.status_code, 200)
            self.assertEqual(started.get_json()["total"], 4)

            next_batch = self.client.get("/api/next")
            self.assertEqual(next_batch.status_code, 200)
            payload = next_batch.get_json()
            self.assertEqual(payload["position"], 4)
            self.assertFalse(payload["running"])
            self.assertEqual(
                [item["action"] for item in payload["results"]],
                ["Logged", "Blocked", "Rate-limited", "Logged"],
            )
            self.assertEqual(
                [item["severity"] for item in payload["results"]],
                ["LOW", "HIGH", "MEDIUM", "LOW"],
            )
            self.assertEqual(payload["results"][1]["prediction"], "DoS")

        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["flows_analysed"], 4)
        self.assertEqual(stats["threats_detected"], 3)
        self.assertEqual(stats["blocked_ips"], 1)
        self.assertEqual(stats["attack_counts"]["DoS"], 1)
        self.assertEqual(stats["attack_counts"]["Probe"], 1)
        self.assertEqual(stats["attack_counts"]["R2L"], 1)

        stopped = self.client.get("/api/next").get_json()
        self.assertFalse(stopped["running"])
        self.assertEqual(stopped["results"], [])

    def test_blocked_ip_management(self):
        self.authenticated_client()
        conn = sqlite3.connect(DB_FILE)
        conn.execute(
            "INSERT INTO blocked_ips (ip_address, reason, status) VALUES (?, ?, 'Blocked')",
            ("203.0.113.7", "DoS"),
        )
        conn.commit()
        block_id = conn.execute("SELECT MAX(block_id) FROM blocked_ips").fetchone()[0]
        conn.close()

        listing = self.client.get("/api/blocked").get_json()
        self.assertEqual(len(listing["blocked"]), 1)
        unblocked = self.client.post(f"/api/unblock/{block_id}")
        self.assertEqual(unblocked.status_code, 200)
        self.assertEqual(unblocked.get_json()["status"], "Unblocked")
        reblocked = self.client.post(f"/api/reblock/{block_id}")
        self.assertEqual(reblocked.get_json()["status"], "Blocked")
        self.assertEqual(self.client.post("/api/unblock/99999").status_code, 404)
        self.assertEqual(self.client.get("/blocked").status_code, 200)

    def test_input_validation(self):
        self.authenticated_client()
        for payload in (
            {"speed_ms": "abc"},
            {"batch_size": 999},
            {"block_threshold": 0.40, "limit_threshold": 0.90},
            {"block_threshold": 1.5},
            {"source": "../../etc/passwd"},
        ):
            with self.subTest(payload=payload):
                response = self.client.post("/api/start", json=payload)
                self.assertEqual(response.status_code, 400)

        bad_report = self.client.get("/api/report?start=30-11-2026&end=2026-11-30")
        self.assertEqual(bad_report.status_code, 400)
        reverse_report = self.client.get("/api/report?start=2026-11-30&end=2026-11-01")
        self.assertEqual(reverse_report.status_code, 400)

    def test_report_json_and_csv_export(self):
        self.authenticated_client()
        today = datetime.now().strftime("%Y-%m-%d")
        report = self.client.get(f"/api/report?start={today}&end={today}")
        self.assertEqual(report.status_code, 200)
        self.assertEqual(report.get_json()["total_flows"], 0)
        self.assertEqual(len(report.get_json()["breakdown"]), 4)

        csv_response = self.client.get(f"/api/report/csv?start={today}&end={today}")
        self.assertEqual(csv_response.status_code, 200)
        self.assertTrue(csv_response.headers["Content-Type"].startswith("text/csv"))
        self.assertTrue(csv_response.data.startswith(b"\xef\xbb\xbf"))
        self.assertIn(b"Attack Class,Detected,Blocked,Rate-limited,Logged", csv_response.data)
        self.assertIn(f"ai_idps_report_{today}_to_{today}.csv", csv_response.headers["Content-Disposition"])

    def test_model_page_and_health_endpoint(self):
        self.authenticated_client()
        model_page = self.client.get("/model")
        self.assertEqual(model_page.status_code, 200)
        self.assertIn(b"Independent NSL-KDD Test Evaluation", model_page.data)

        health = self.client.get("/api/health").get_json()
        self.assertIn(health["status"], ("ok", "degraded"))
        self.assertIn("model", health)
        self.assertIn("database", health)

    def test_csrf_protection_when_enabled(self):
        with patch.dict(app_module.app.config, {"CSRF_ENABLED": True}):
            client = app_module.app.test_client()
            self.assertEqual(client.get("/login").status_code, 200)
            without_token = client.post(
                "/login", data={"email": "x@example.com", "password": "password123"}
            )
            self.assertEqual(without_token.status_code, 403)

            token = client.get("/api/csrf").get_json()["csrf_token"]
            with_token = client.post(
                "/login",
                data={
                    "email": "x@example.com",
                    "password": "password123",
                    "csrf_token": token,
                },
            )
            self.assertEqual(with_token.status_code, 200)


if __name__ == "__main__":
    unittest.main()
