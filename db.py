"""
SQLite database connection, schema initialization, and metrics synchronization.

Configuration is read from environment variables so the same code works for
local demonstration, tests and a future WSGI deployment:

    AI_IDPS_DB            path to the SQLite database file
    AI_IDPS_SCHEMA        path to the SQL schema file
    AI_IDPS_METRICS       path to models/metrics.json
"""

import json
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_FILE = os.environ.get("AI_IDPS_DB") or os.path.join(BASE_DIR, "idps.db")
SCHEMA_FILE = os.environ.get("AI_IDPS_SCHEMA") or os.path.join(BASE_DIR, "schema.sql")
LEGACY_SCHEMA_FILE = os.path.join(BASE_DIR, "schmea.sql")
METRICS_FILE = os.environ.get("AI_IDPS_METRICS") or os.path.join(BASE_DIR, "models", "metrics.json")

FALLBACK_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'analyst',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS traffic_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(user_id),
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT,
    service TEXT,
    src_bytes INTEGER,
    dst_bytes INTEGER,
    logged_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    block_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    reason TEXT,
    blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    status TEXT DEFAULT 'Blocked'
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id INTEGER REFERENCES traffic_logs(log_id),
    block_id INTEGER REFERENCES blocked_ips(block_id),
    attack_type TEXT,
    confidence REAL,
    severity TEXT,
    action_taken TEXT,
    alert_time DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS model_info (
    model_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(user_id),
    algorithm TEXT,
    accuracy REAL,
    f1_score REAL,
    trained_on DATETIME DEFAULT CURRENT_TIMESTAMP
);
"""

REQUIRED_TABLES = (
    "users",
    "traffic_logs",
    "blocked_ips",
    "alerts",
    "model_info",
)


def get_connection():
    """Return a configured SQLite connection with foreign keys enabled."""
    parent = os.path.dirname(os.path.abspath(DB_FILE))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _read_schema():
    """Prefer schema.sql; fall back to the legacy spelling, then embedded SQL."""
    for path in (SCHEMA_FILE, LEGACY_SCHEMA_FILE):
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as handle:
                return handle.read(), path
    return FALLBACK_SCHEMA, "embedded fallback"


def init_db():
    """
    Create tables from the canonical schema and synchronize model metrics.

    Safe to call repeatedly: every statement uses IF NOT EXISTS and metric rows
    are only replaced when the trained_on timestamp changes.
    """
    schema_sql, source = _read_schema()
    conn = get_connection()
    try:
        conn.executescript(schema_sql)
        conn.commit()
        sync_model_info(conn)
        return source
    finally:
        conn.close()


def is_db_ready():
    """Return True when all required tables exist."""
    if not os.path.exists(DB_FILE):
        return False
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        existing = {row["name"] for row in rows}
        return all(table in existing for table in REQUIRED_TABLES)
    finally:
        conn.close()


def sync_model_info(conn=None, user_id=None):
    """Load models/metrics.json into model_info without duplicating old rows."""
    if not os.path.exists(METRICS_FILE):
        return 0

    try:
        with open(METRICS_FILE, "r", encoding="utf-8") as handle:
            metrics = json.load(handle)
    except (OSError, ValueError):
        return 0

    models = metrics.get("models") or []
    trained_on = metrics.get("trained_on")
    if not models or not trained_on:
        return 0

    own_conn = False
    if conn is None:
        conn = get_connection()
        own_conn = True

    inserted = 0
    try:
        if user_id is None:
            user_row = conn.execute(
                "SELECT user_id FROM users ORDER BY user_id ASC LIMIT 1"
            ).fetchone()
            user_id = user_row["user_id"] if user_row else None

        existing = conn.execute(
            "SELECT COUNT(*) AS cnt FROM model_info WHERE trained_on = ?",
            (trained_on,),
        ).fetchone()["cnt"]
        if existing:
            return 0

        conn.execute("DELETE FROM model_info")
        for model in models:
            conn.execute(
                """
                INSERT INTO model_info (user_id, algorithm, accuracy, f1_score, trained_on)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    str(model.get("algorithm", "Unknown")),
                    float(model.get("accuracy", 0.0)),
                    float(model.get("f1_score", 0.0)),
                    trained_on,
                ),
            )
            inserted += 1
        conn.commit()
        return inserted
    finally:
        if own_conn:
            conn.close()
