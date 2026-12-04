"""
Main Flask web application for AI-IDPS.

Handles authentication, simulated traffic replay from data/KDDTest.txt,
threat detection, confidence-based prevention decisions, dashboards and APIs.

IMPORTANT: this is a dataset replay application. "Blocked" and "Rate-limited"
are recorded decisions in SQLite; this app does not configure an OS firewall
and does not perform live packet capture.
"""

import csv
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask,
    Response,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from db import DB_FILE, METRICS_FILE, init_db, is_db_ready, sync_model_info
from ml.detect import artifact_status, predict
from ml.preprocess import load_dataset
from prevent import apply_action, get_thresholds, set_thresholds

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEST_DATA_PATH = os.environ.get("AI_IDPS_TEST_DATA") or os.path.join(
    BASE_DIR, "data", "KDDTest.txt"
)
DEFAULT_SOURCE = "data/KDDTest.txt"

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 8
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 15 * 60


def _env_flag(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _load_secret_key():
    """Use an explicit env secret, or persist a generated key in instance/."""
    configured = os.environ.get("AI_IDPS_SECRET_KEY") or os.environ.get("SECRET_KEY")
    if configured:
        return configured

    key_file = os.environ.get("AI_IDPS_SECRET_KEY_FILE") or os.path.join(
        BASE_DIR, "instance", "secret_key"
    )
    try:
        os.makedirs(os.path.dirname(os.path.abspath(key_file)), exist_ok=True)
        if os.path.exists(key_file):
            with open(key_file, "r", encoding="utf-8") as handle:
                existing = handle.read().strip()
            if len(existing) >= 32:
                return existing
        key = secrets.token_urlsafe(48)
        with open(key_file, "w", encoding="utf-8") as handle:
            handle.write(key)
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass  # Windows ignores POSIX permission bits.
        return key
    except OSError:
        # Ephemeral fallback: sessions reset on restart, but the app still runs.
        return secrets.token_urlsafe(48)


app = Flask(__name__)
app.secret_key = _load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_env_flag("AI_IDPS_COOKIE_SECURE"),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1024 * 1024,
    CSRF_ENABLED=not _env_flag("AI_IDPS_DISABLE_CSRF"),
    JSON_SORT_KEYS=False,
)

# In-memory replay state for simulated live traffic.
stream = {
    "data": None,
    "pos": 0,
    "total": 0,
    "running": False,
    "speed_ms": 1000,
    "batch_size": 5,
    "source": DEFAULT_SOURCE,
}

# Realistic external/LAN source IPs and internal destination server IPs used
# only to make the replayed NSL-KDD records readable in the console.
SRC_IP_POOL = (
    [f"192.168.{s}.{h}" for s in (1, 2, 3, 4) for h in range(10, 40)]
    + [f"172.16.{s}.{h}" for s in (1, 4, 8) for h in range(5, 25)]
    + [f"203.0.113.{h}" for h in range(12, 42)]
    + [f"198.51.100.{h}" for h in range(15, 45)]
)
DST_IP_POOL = [f"10.0.0.{h}" for h in range(5, 30)]

_login_attempts = {}
_login_lock = threading.Lock()

try:
    init_db()
except (OSError, sqlite3.Error, ValueError) as exc:
    app.logger.error("Database initialization failed: %s", exc)


def csrf_token():
    """Create (once) and return the per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token}


@app.context_processor
def inject_static_version():
    """Append an mtime-based cache-buster to static asset URLs."""

    def static_version(filename):
        path = os.path.join(app.static_folder, filename)
        try:
            return int(os.path.getmtime(path))
        except OSError:
            return 0

    return {"static_v": static_version}


@app.before_request
def enforce_csrf():
    """Protect all state-changing requests unless explicitly disabled for tests."""
    if not app.config.get("CSRF_ENABLED", True):
        return None
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    supplied = request.headers.get("X-CSRF-Token")
    if not supplied and request.is_json:
        payload = request.get_json(silent=True) or {}
        supplied = payload.get("csrf_token")
    if not supplied:
        supplied = request.form.get("csrf_token")

    expected = session.get("csrf_token")
    # A token only counts when the server actually issued one for this session.
    if expected and supplied and hmac.compare_digest(str(expected), str(supplied)):
        return None
    if not expected:
        # Force issuance of a token so the client can retry with a valid one.
        csrf_token()

    if request.path.startswith("/api/") or request.is_json:
        return jsonify(error="Invalid or missing CSRF token"), 403
    return Response(
        "<!doctype html><title>Request rejected</title>"
        "<h1>Request rejected</h1><p>Invalid or missing CSRF token. Reload the page and try again.</p>",
        status=403,
        mimetype="text/html",
    )


@app.after_request
def apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


def get_db():
    """Return a per-request SQLite connection stored on flask.g."""
    if "db" not in g:
        conn = sqlite3.connect(DB_FILE, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def login_required(view):
    """Protect pages and JSON routes behind a valid active session."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if user_id is None:
            return _unauthorized()
        try:
            user = get_db().execute(
                "SELECT user_id FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
        except sqlite3.Error:
            user = None
        if user is None:
            session.clear()
            return _unauthorized()
        return view(*args, **kwargs)

    return wrapped


def _unauthorized():
    if request.path.startswith("/api/"):
        return jsonify(error="Authentication required"), 401
    return redirect(url_for("login"))


def random_src_ip():
    import random

    return random.choice(SRC_IP_POOL)


def random_dst_ip():
    import random

    return random.choice(DST_IP_POOL)


def load_metrics_json():
    """Read the latest evaluation metrics, tolerating missing/corrupt files."""
    if not os.path.exists(METRICS_FILE):
        return None
    try:
        with open(METRICS_FILE, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def ensure_stream_loaded():
    """Load the replay dataset once, on first use."""
    if stream["data"] is None:
        dataset = load_dataset(TEST_DATA_PATH)
        if "label" not in dataset.columns:
            raise ValueError("Replay dataset must contain a label column")
        stream["data"] = dataset.reset_index(drop=True)
        stream["total"] = len(stream["data"])
    return stream["data"]


def parse_config_int(value, name, minimum, maximum, default):
    if value is None or value == "":
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= number <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return number


def parse_report_dates(start_value, end_value):
    """Return validated ISO date strings or (None, None, error message)."""
    start_value = start_value or ""
    end_value = end_value or ""
    try:
        start_date = datetime.strptime(start_value, "%Y-%m-%d").date()
        end_date = datetime.strptime(end_value, "%Y-%m-%d").date()
    except ValueError:
        return None, None, "Dates must use the YYYY-MM-DD format."
    if start_date > end_date:
        return None, None, "The start date cannot be after the end date."
    return start_date.isoformat(), end_date.isoformat(), None


def _login_attempt_key(email):
    return f"{email}|{request.remote_addr or 'unknown'}"


def _login_is_throttled(key):
    now = datetime.now().timestamp()
    with _login_lock:
        attempts = [ts for ts in _login_attempts.get(key, []) if now - ts < LOGIN_WINDOW_SECONDS]
        _login_attempts[key] = attempts
        return len(attempts) >= LOGIN_MAX_ATTEMPTS


def _record_failed_login(key):
    with _login_lock:
        _login_attempts.setdefault(key, []).append(datetime.now().timestamp())


def _clear_login_attempts(key):
    with _login_lock:
        _login_attempts.pop(key, None)


# ---------------- Authentication Routes ----------------

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        form_data = {"username": username, "email": email}

        if not username or not email or not password or not confirm_password:
            error = "All fields are required."
        elif len(username) < 2 or len(username) > 80:
            error = "Full name must be between 2 and 80 characters."
        elif len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
            error = "Enter a valid email address."
        elif len(password) < MIN_PASSWORD_LENGTH or len(password) > 128:
            error = f"Password must be between {MIN_PASSWORD_LENGTH} and 128 characters."
        elif password != confirm_password:
            error = "Passwords do not match."
        else:
            error = None

        if error:
            return render_template("register.html", error=error, form_data=form_data)

        db = get_db()
        user_count = db.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
        role = "admin" if user_count == 0 else "analyst"
        try:
            cursor = db.execute(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                (username, email, generate_password_hash(password), role),
            )
            db.commit()
            if role == "admin":
                sync_model_info(db, user_id=cursor.lastrowid)
        except sqlite3.IntegrityError:
            return render_template(
                "register.html",
                error="An account with this email address already exists.",
                form_data=form_data,
            )
        except sqlite3.Error:
            db.rollback()
            return render_template(
                "register.html",
                error="Registration could not be completed. Please try again.",
                form_data=form_data,
            )
        return redirect(url_for("login", registered=1))

    return render_template("register.html", form_data={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    success = (
        "Account created successfully. Please sign in."
        if request.args.get("registered")
        else None
    )

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        attempt_key = _login_attempt_key(email)

        if _login_is_throttled(attempt_key):
            return render_template(
                "login.html",
                error="Too many failed sign-in attempts. Try again in a few minutes.",
                email=email,
            )

        user = None
        try:
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
        except sqlite3.Error:
            app.logger.exception("Login database lookup failed")

        if user and check_password_hash(user["password_hash"], password):
            _clear_login_attempts(attempt_key)
            session.clear()  # Prevent session fixation on privilege change.
            session["user_id"] = user["user_id"]
            session["username"] = user["username"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            session.permanent = True
            csrf_token()  # Issue a fresh CSRF token for the new session.
            return redirect(url_for("dashboard"))

        _record_failed_login(attempt_key)
        return render_template("login.html", error="Invalid email or password.", email=email)

    return render_template("login.html", success=success)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    stream["running"] = False
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/csrf")
def api_csrf():
    """Provide a CSRF token for scripted API clients."""
    return jsonify(csrf_token=csrf_token())


@app.route("/api/health")
def api_health():
    """Lightweight readiness check for the database, dataset and ML artifacts."""
    dataset_available = os.path.exists(TEST_DATA_PATH)
    db_ready = is_db_ready()
    model = artifact_status()
    healthy = db_ready and dataset_available and not model["error"]
    return jsonify(
        status="ok" if healthy else "degraded",
        database={"ready": db_ready, "path": os.path.relpath(DB_FILE, BASE_DIR).replace("\\", "/")},
        dataset={
            "available": dataset_available,
            "path": os.path.relpath(TEST_DATA_PATH, BASE_DIR).replace("\\", "/"),
        },
        model=model,
        replay_position=stream["pos"],
        replay_total=stream["total"],
        monitoring=stream["running"],
        thresholds=get_thresholds(),
    )


# ---------------- Dashboard Page Routes ----------------

@app.route("/monitor")
@login_required
def monitor_start():
    thresholds = get_thresholds()
    metrics = load_metrics_json() or {}
    return render_template(
        "monitor_start.html",
        active_page="monitor",
        running=stream["running"],
        pos=stream["pos"],
        total=stream["total"],
        speed_ms=stream["speed_ms"],
        batch_size=stream["batch_size"],
        block_threshold=thresholds["block_threshold"],
        limit_threshold=thresholds["limit_threshold"],
        active_model=metrics.get("selected_model", "Random Forest"),
    )


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        running=stream["running"],
        speed_ms=stream["speed_ms"],
    )


@app.route("/live")
@login_required
def live():
    recent_rows = get_db().execute(
        """
        SELECT t.log_id, t.src_ip, t.dst_ip, t.protocol, t.service,
               t.src_bytes, t.dst_bytes, t.logged_at,
               COALESCE(a.attack_type, 'Normal') AS prediction,
               COALESCE(a.confidence, 1.0) AS confidence,
               COALESCE(a.severity, 'LOW') AS severity,
               COALESCE(a.action_taken, 'Logged') AS action_taken
        FROM traffic_logs t
        LEFT JOIN alerts a ON t.log_id = a.log_id
        ORDER BY t.log_id DESC
        LIMIT 25
        """
    ).fetchall()
    return render_template(
        "live.html",
        active_page="live",
        running=stream["running"],
        pos=stream["pos"],
        total=stream["total"],
        speed_ms=stream["speed_ms"],
        recent_rows=recent_rows,
    )


@app.route("/alerts")
@login_required
def alerts():
    severity = request.args.get("severity", "ALL").upper()
    db = get_db()
    if severity in ("HIGH", "MEDIUM", "LOW"):
        rows = db.execute(
            """
            SELECT a.*, t.src_ip, t.dst_ip, t.protocol, t.service
            FROM alerts a JOIN traffic_logs t ON a.log_id = t.log_id
            WHERE a.severity = ? ORDER BY a.alert_id DESC LIMIT 200
            """,
            (severity,),
        ).fetchall()
    else:
        severity = "ALL"
        rows = db.execute(
            """
            SELECT a.*, t.src_ip, t.dst_ip, t.protocol, t.service
            FROM alerts a JOIN traffic_logs t ON a.log_id = t.log_id
            ORDER BY a.alert_id DESC LIMIT 200
            """
        ).fetchall()

    return render_template(
        "alerts.html", active_page="alerts", alerts=rows, selected_severity=severity
    )


@app.route("/blocked")
@login_required
def blocked():
    rows = get_db().execute(
        "SELECT * FROM blocked_ips ORDER BY block_id DESC LIMIT 500"
    ).fetchall()
    return render_template("blocked.html", active_page="blocked", blocked_list=rows)


@app.route("/model")
@login_required
def model_performance():
    db = get_db()
    sync_model_info(db)
    model_rows = db.execute(
        "SELECT * FROM model_info ORDER BY model_id ASC"
    ).fetchall()
    return render_template(
        "model.html",
        active_page="model",
        model_rows=model_rows,
        metrics=load_metrics_json(),
    )


@app.route("/reports")
@login_required
def reports():
    today = datetime.now().strftime("%Y-%m-%d")
    week_ago = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d")
    return render_template(
        "reports.html",
        active_page="reports",
        default_start=week_ago,
        default_end=today,
    )


# ---------------- JSON & CSV API Routes ----------------

@app.route("/api/start", methods=["POST"])
@login_required
def api_start():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify(error="Request body must be a JSON object"), 400

    source = payload.get("source", stream["source"])
    if source not in (DEFAULT_SOURCE, stream["source"]):
        return jsonify(error=f"Unsupported traffic source: {source}"), 400

    try:
        speed_ms = parse_config_int(
            payload.get("speed_ms"), "speed_ms", 250, 5000, stream["speed_ms"]
        )
        batch_size = parse_config_int(
            payload.get("batch_size"), "batch_size", 1, 20, stream["batch_size"]
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    try:
        ensure_stream_loaded()
    except (FileNotFoundError, OSError, ValueError) as exc:
        return jsonify(error=str(exc)), 404
    except Exception:  # noqa: BLE001 - malformed pandas input must not crash the API
        app.logger.exception("Failed to load replay dataset")
        return jsonify(error="Replay dataset could not be parsed"), 500

    if payload.get("reset", False) or stream["pos"] >= stream["total"]:
        stream["pos"] = 0

    block_threshold = payload.get("block_threshold")
    limit_threshold = payload.get("limit_threshold")
    if block_threshold is not None or limit_threshold is not None:
        try:
            set_thresholds(block_threshold, limit_threshold)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    stream["speed_ms"] = speed_ms
    stream["batch_size"] = batch_size
    stream["source"] = source
    stream["running"] = True
    thresholds = get_thresholds()
    return jsonify(
        status="running",
        pos=stream["pos"],
        total=stream["total"],
        speed_ms=stream["speed_ms"],
        batch_size=stream["batch_size"],
        block_threshold=thresholds["block_threshold"],
        limit_threshold=thresholds["limit_threshold"],
    )


@app.route("/api/stop", methods=["POST"])
@login_required
def api_stop():
    stream["running"] = False
    return jsonify(status="stopped", pos=stream["pos"], total=stream["total"])


@app.route("/api/next")
@login_required
def api_next():
    if not stream["running"]:
        return jsonify(
            results=[], position=stream["pos"], total=stream["total"], running=False
        )

    try:
        ensure_stream_loaded()
    except (FileNotFoundError, OSError, ValueError) as exc:
        stream["running"] = False
        return jsonify(error=str(exc), results=[], running=False), 404

    if stream["pos"] >= stream["total"]:
        stream["running"] = False
        return jsonify(
            results=[], position=stream["pos"], total=stream["total"], running=False
        )

    start = stream["pos"]
    batch = stream["data"].iloc[start : start + stream["batch_size"]]
    stream["pos"] += len(batch)
    if stream["pos"] >= stream["total"]:
        stream["running"] = False

    db = get_db()
    results = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        for _, row in batch.iterrows():
            actual_family = str(row.get("label", "Unknown"))
            record = row.drop(labels=["label"]).to_dict() if "label" in row else row.to_dict()
            label, confidence = predict(record)
            src_ip = random_src_ip()
            dst_ip = random_dst_ip()
            protocol = str(record["protocol_type"])
            service = str(record["service"])
            src_bytes = int(record["src_bytes"])
            dst_bytes = int(record["dst_bytes"])

            cursor = db.execute(
                """
                INSERT INTO traffic_logs
                (user_id, src_ip, dst_ip, protocol, service, src_bytes, dst_bytes, logged_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session["user_id"],
                    src_ip,
                    dst_ip,
                    protocol,
                    service,
                    src_bytes,
                    dst_bytes,
                    now_str,
                ),
            )
            action, severity = apply_action(
                db, cursor.lastrowid, src_ip, label, confidence, timestamp=now_str
            )
            results.append(
                {
                    "log_id": cursor.lastrowid,
                    "time": now_str,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": protocol,
                    "service": service,
                    "src_bytes": src_bytes,
                    "dst_bytes": dst_bytes,
                    "prediction": label,
                    "actual_family": actual_family,
                    # Kept as a percentage for compatibility with the existing UI.
                    "confidence": round(confidence * 100, 1),
                    "confidence_fraction": round(confidence, 4),
                    "severity": severity,
                    "action": action,
                }
            )
        db.commit()
    except Exception:  # noqa: BLE001 - keep the API JSON-safe on any failure
        db.rollback()
        stream["running"] = False
        app.logger.exception("Detection/prevention batch failed")
        return jsonify(error="Detection failed. Check server logs and model artifacts."), 500

    return jsonify(
        results=results,
        position=stream["pos"],
        total=stream["total"],
        running=stream["running"],
        speed_ms=stream["speed_ms"],
    )


@app.route("/api/stats")
@login_required
def api_stats():
    db = get_db()
    flows_analysed = db.execute("SELECT COUNT(*) AS c FROM traffic_logs").fetchone()["c"]
    threats_detected = db.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
    blocked_ips = db.execute(
        "SELECT COUNT(*) AS c FROM blocked_ips WHERE status = 'Blocked'"
    ).fetchone()["c"]

    rf_row = db.execute(
        """
        SELECT accuracy FROM model_info
        WHERE algorithm = 'Random Forest' ORDER BY model_id DESC LIMIT 1
        """
    ).fetchone()
    if rf_row:
        model_accuracy = round(float(rf_row["accuracy"]) * 100, 2)
    else:
        metrics = load_metrics_json() or {}
        model_accuracy = 0.0
        for model in metrics.get("models", []):
            if model.get("algorithm") == "Random Forest":
                model_accuracy = round(float(model.get("accuracy", 0.0)) * 100, 2)

    attack_counts = {"DoS": 0, "Probe": 0, "R2L": 0, "U2R": 0}
    for row in db.execute(
        "SELECT attack_type, COUNT(*) AS cnt FROM alerts GROUP BY attack_type"
    ).fetchall():
        if row["attack_type"] in attack_counts:
            attack_counts[row["attack_type"]] = row["cnt"]

    timeline_rows = list(
        reversed(
            db.execute(
                """
                SELECT strftime('%H:%M:%S', t.logged_at) AS bucket,
                       SUM(CASE WHEN a.alert_id IS NULL THEN 1 ELSE 0 END) AS normal_cnt,
                       SUM(CASE WHEN a.alert_id IS NOT NULL THEN 1 ELSE 0 END) AS attack_cnt
                FROM traffic_logs t LEFT JOIN alerts a ON t.log_id = a.log_id
                GROUP BY bucket ORDER BY t.logged_at DESC LIMIT 12
                """
            ).fetchall()
        )
    )
    recent_alerts = [
        dict(row)
        for row in db.execute(
            """
            SELECT a.alert_id, a.attack_type, a.confidence, a.severity,
                   a.action_taken, a.alert_time, t.src_ip, t.service
            FROM alerts a JOIN traffic_logs t ON a.log_id = t.log_id
            ORDER BY a.alert_id DESC LIMIT 8
            """
        ).fetchall()
    ]

    return jsonify(
        flows_analysed=flows_analysed,
        threats_detected=threats_detected,
        blocked_ips=blocked_ips,
        model_accuracy=model_accuracy,
        running=stream["running"],
        position=stream["pos"],
        total=stream["total"],
        speed_ms=stream["speed_ms"],
        attack_counts=attack_counts,
        timeline={
            "labels": [row["bucket"] for row in timeline_rows],
            "normal": [row["normal_cnt"] for row in timeline_rows],
            "attack": [row["attack_cnt"] for row in timeline_rows],
        },
        recent_alerts=recent_alerts,
    )


@app.route("/api/alerts")
@login_required
def api_alerts():
    severity = request.args.get("severity", "ALL").upper()
    db = get_db()
    if severity in ("HIGH", "MEDIUM", "LOW"):
        rows = db.execute(
            """
            SELECT a.*, t.src_ip, t.dst_ip, t.protocol, t.service
            FROM alerts a JOIN traffic_logs t ON a.log_id = t.log_id
            WHERE a.severity = ? ORDER BY a.alert_id DESC LIMIT 200
            """,
            (severity,),
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT a.*, t.src_ip, t.dst_ip, t.protocol, t.service
            FROM alerts a JOIN traffic_logs t ON a.log_id = t.log_id
            ORDER BY a.alert_id DESC LIMIT 200
            """
        ).fetchall()
    return jsonify(alerts=[dict(row) for row in rows])


@app.route("/api/blocked")
@login_required
def api_blocked():
    rows = get_db().execute(
        "SELECT * FROM blocked_ips ORDER BY block_id DESC LIMIT 500"
    ).fetchall()
    return jsonify(blocked=[dict(row) for row in rows])


@app.route("/api/unblock/<int:block_id>", methods=["POST"])
@login_required
def api_unblock(block_id):
    db = get_db()
    cursor = db.execute(
        "UPDATE blocked_ips SET status = 'Unblocked' WHERE block_id = ?", (block_id,)
    )
    if cursor.rowcount == 0:
        return jsonify(error="Blocked IP record not found"), 404
    db.commit()
    return jsonify(status="Unblocked", block_id=block_id)


@app.route("/api/reblock/<int:block_id>", methods=["POST"])
@login_required
def api_reblock(block_id):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db = get_db()
    cursor = db.execute(
        "UPDATE blocked_ips SET status = 'Blocked', blocked_at = ? WHERE block_id = ?",
        (now, block_id),
    )
    if cursor.rowcount == 0:
        return jsonify(error="Blocked IP record not found"), 404
    db.commit()
    return jsonify(status="Blocked", block_id=block_id, blocked_at=now)


@app.route("/api/models")
@login_required
def api_models():
    db = get_db()
    sync_model_info(db)
    models = [
        dict(row)
        for row in db.execute("SELECT * FROM model_info ORDER BY model_id ASC").fetchall()
    ]
    return jsonify(models=models, metrics=load_metrics_json())


def build_report_data(db, start_date, end_date):
    """Query traffic_logs and alerts within [start_date, end_date] inclusive."""
    start_ts = f"{start_date} 00:00:00"
    end_ts = f"{end_date} 23:59:59"

    total_flows = db.execute(
        "SELECT COUNT(*) AS c FROM traffic_logs WHERE logged_at BETWEEN ? AND ?",
        (start_ts, end_ts),
    ).fetchone()["c"]

    rows = db.execute(
        """
        SELECT attack_type,
               COUNT(*) AS detected,
               SUM(CASE WHEN action_taken = 'Blocked' THEN 1 ELSE 0 END) AS blocked,
               SUM(CASE WHEN action_taken = 'Rate-limited' THEN 1 ELSE 0 END) AS rate_limited,
               SUM(CASE WHEN action_taken = 'Logged' THEN 1 ELSE 0 END) AS logged
        FROM alerts WHERE alert_time BETWEEN ? AND ?
        GROUP BY attack_type
        """,
        (start_ts, end_ts),
    ).fetchall()
    by_class = {row["attack_type"]: dict(row) for row in rows}

    breakdown = []
    totals = {"detected": 0, "blocked": 0, "rate_limited": 0, "logged": 0}
    for attack_type in ("DoS", "Probe", "R2L", "U2R"):
        item = by_class.get(
            attack_type,
            {
                "attack_type": attack_type,
                "detected": 0,
                "blocked": 0,
                "rate_limited": 0,
                "logged": 0,
            },
        )
        entry = {
            "attack_type": attack_type,
            "detected": int(item["detected"] or 0),
            "blocked": int(item["blocked"] or 0),
            "rate_limited": int(item["rate_limited"] or 0),
            "logged": int(item["logged"] or 0),
        }
        breakdown.append(entry)
        for key in totals:
            totals[key] += entry[key]

    return {
        "start": start_date,
        "end": end_date,
        "total_flows": int(total_flows),
        "total_threats": totals["detected"],
        "total_blocked": totals["blocked"],
        "total_rate_limited": totals["rate_limited"],
        "total_logged": totals["logged"],
        "breakdown": breakdown,
    }


def _report_range_from_request():
    today = datetime.now().strftime("%Y-%m-%d")
    week_ago = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d")
    return parse_report_dates(
        request.args.get("start") or week_ago,
        request.args.get("end") or today,
    )


@app.route("/api/report")
@login_required
def api_report():
    start_date, end_date, error = _report_range_from_request()
    if error:
        return jsonify(error=error), 400
    return jsonify(build_report_data(get_db(), start_date, end_date))


@app.route("/api/report/csv")
@login_required
def api_report_csv():
    start_date, end_date, error = _report_range_from_request()
    if error:
        return jsonify(error=error), 400

    report = build_report_data(get_db(), start_date, end_date)
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["AI-IDPS Threat Summary Report (dataset replay simulation)"])
    writer.writerow(["Period Start", report["start"], "Period End", report["end"]])
    writer.writerow(["Total Flows Analysed", report["total_flows"]])
    writer.writerow([])
    writer.writerow(["Attack Class", "Detected", "Blocked", "Rate-limited", "Logged"])
    for row in report["breakdown"]:
        writer.writerow(
            [
                row["attack_type"],
                row["detected"],
                row["blocked"],
                row["rate_limited"],
                row["logged"],
            ]
        )
    writer.writerow(
        [
            "Total",
            report["total_threats"],
            report["total_blocked"],
            report["total_rate_limited"],
            report["total_logged"],
        ]
    )

    # UTF-8 BOM keeps Microsoft Excel from mangling the report.
    payload = "\ufeff" + output.getvalue()
    filename = f"ai_idps_report_{start_date}_to_{end_date}.csv"
    return Response(
        payload,
        content_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------------- Error Handling ----------------

@app.errorhandler(404)
def handle_not_found(exc):
    if request.path.startswith("/api/"):
        return jsonify(error="Resource not found"), 404
    return render_template("error.html", code=404, message="The requested page does not exist."), 404


@app.errorhandler(500)
def handle_server_error(exc):
    app.logger.exception("Unhandled server error", exc_info=exc)
    if request.path.startswith("/api/"):
        return jsonify(error="Internal server error"), 500
    return render_template(
        "error.html", code=500, message="Something went wrong. Please try again later."
    ), 500


@app.errorhandler(413)
def handle_too_large(exc):
    if request.path.startswith("/api/"):
        return jsonify(error="Request payload is too large"), 413
    return render_template("error.html", code=413, message="Request payload is too large."), 413


if __name__ == "__main__":
    debug_enabled = _env_flag("FLASK_DEBUG")
    app.run(
        host=os.environ.get("AI_IDPS_HOST", "127.0.0.1"),
        port=int(os.environ.get("AI_IDPS_PORT", "5000")),
        debug=debug_enabled,
    )
