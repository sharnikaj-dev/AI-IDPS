"""
Seed a demo admin account and replay a short batch of NSL-KDD test records.

The script is idempotent: running it again will not duplicate the demo traffic
unless --force is supplied. Existing datasets, reports and database rows are
never deleted.

    python seed_demo.py
    python seed_demo.py --force
"""

import os
import random
import sys
from datetime import datetime

from werkzeug.security import generate_password_hash

from db import get_connection, init_db, sync_model_info
from ml.detect import predict
from ml.preprocess import load_dataset
from prevent import apply_action

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEST_DATA_PATH = os.environ.get("AI_IDPS_TEST_DATA") or os.path.join(
    BASE_DIR, "data", "KDDTest.txt"
)
DEMO_ADMIN = {
    "username": os.environ.get("AI_IDPS_DEMO_NAME", "Sharnika J"),
    "email": os.environ.get("AI_IDPS_DEMO_EMAIL", "admin@aiidps.local"),
    "password": os.environ.get("AI_IDPS_DEMO_PASSWORD", "admin123"),
}
DEMO_RECORD_COUNT = 60


def seed(force=False):
    init_db()
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT user_id FROM users WHERE email = ?", (DEMO_ADMIN["email"],)
        ).fetchone()
        if user:
            user_id = user["user_id"]
            print(f"Demo account already exists: {DEMO_ADMIN['email']}")
        else:
            cursor = conn.execute(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, 'admin')",
                (
                    DEMO_ADMIN["username"],
                    DEMO_ADMIN["email"],
                    generate_password_hash(DEMO_ADMIN["password"]),
                ),
            )
            user_id = cursor.lastrowid
            conn.commit()
            print(f"Created demo admin: {DEMO_ADMIN['email']} / {DEMO_ADMIN['password']}")

        sync_model_info(conn, user_id=user_id)

        already_seeded = conn.execute(
            "SELECT COUNT(*) AS cnt FROM traffic_logs WHERE user_id = ?", (user_id,)
        ).fetchone()["cnt"]
        if already_seeded and not force:
            print(
                f"Demo data already present ({already_seeded} flows). "
                "Use --force to replay another batch."
            )
            return

        if not os.path.exists(TEST_DATA_PATH):
            raise FileNotFoundError(f"Dataset not found: {TEST_DATA_PATH}")

        frame = load_dataset(TEST_DATA_PATH).head(DEMO_RECORD_COUNT)
        source_pool = [
            f"192.168.1.{i}" for i in range(15, 45)
        ] + [f"203.0.113.{i}" for i in range(10, 25)]
        destination_pool = [f"10.0.0.{i}" for i in range(5, 15)]
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for _, row in frame.iterrows():
            record = row.drop(labels=["label"]).to_dict()
            label, confidence = predict(record)
            src_ip = random.choice(source_pool)
            dst_ip = random.choice(destination_pool)
            cursor = conn.execute(
                """
                INSERT INTO traffic_logs
                (user_id, src_ip, dst_ip, protocol, service, src_bytes, dst_bytes, logged_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    src_ip,
                    dst_ip,
                    str(record["protocol_type"]),
                    str(record["service"]),
                    int(record["src_bytes"]),
                    int(record["dst_bytes"]),
                    now_str,
                ),
            )
            apply_action(
                conn, cursor.lastrowid, src_ip, label, confidence, timestamp=now_str
            )
        conn.commit()
        print(f"Seeded {len(frame)} traffic flows into idps.db successfully.")
    finally:
        conn.close()


if __name__ == "__main__":
    seed(force="--force" in sys.argv[1:])
