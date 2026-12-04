# AI-IDPS — AI-Driven Cyber Threat Detection and Intelligent Intrusion Prevention

AI-IDPS is an MCA-level cybersecurity application that combines machine-learning-based network intrusion detection with a confidence-driven prevention policy. It replays records from the NSL-KDD dataset, classifies each record as **Normal**, **DoS**, **Probe**, **R2L** or **U2R**, and records proportionate prevention decisions in SQLite.

> **Important scope note:** This is a **dataset-based traffic replay simulator**. It does **not** perform live packet capture and does **not** configure an operating-system firewall, iptables, Windows Defender, or any network device. “Blocked” and “Rate-limited” are decisions recorded in the application database for demonstration and evaluation.

---

## 1. Features

- Five-class intrusion classification: Normal, DoS, Probe, R2L, U2R.
- Three-model comparison: Decision Tree, Random Forest (`class_weight="balanced"`), XGBoost.
- Random Forest deployed as the primary detector using Random Forest vote-fraction confidence.
- Confidence-based prevention policy with configurable, validated thresholds:
  - Attack with confidence **>= 0.90** → **Blocked** / HIGH
  - Attack with confidence **0.60 – <0.90** → **Rate-limited** / MEDIUM
  - Attack with confidence **< 0.60** → **Logged** / LOW
  - Normal traffic → **Logged** with no attack alert
- Flask web console with registration, login/logout, dashboard, start/stop replay, live detection feed, alerts, simulated blocked-IP management, model performance and date-range reports.
- JSON APIs for monitoring, statistics, alerts, blocked IPs, models, reports and health checks.
- CSV report export with UTF-8 BOM for Microsoft Excel compatibility.
- SQLite persistence with parameterized queries and foreign keys.
- Secure password hashing via Werkzeug, CSRF protection, session hardening, login throttling and input validation.
- Responsive cybersecurity dashboard with KPI cards, charts, tables, empty states, loading indicators and error feedback.

---

## 2. Architecture

```
                          ┌───────────────────────────┐
                          │  NSL-KDD KDDTrain.txt     │
                          │  (offline training)       │
                          └────────────┬──────────────┘
                                       │
                    ┌──────────────────▼──────────────────┐
                    │ ml/train.py                          │
                    │ - clean + map 5 families             │
                    │ - stratified 80/20 split             │
                    │ - fit preprocessor on train only     │
                    │ - DT / RF / XGBoost comparison       │
                    │ - holdout + independent KDDTest eval │
                    └──────────────────┬──────────────────┘
                                       │
                  ┌────────────────────┼────────────────────┐
                  ▼                    ▼                    ▼
        models/model.pkl   models/preprocessor.pkl   models/metrics.json
                  │                    │                    │
                  └────────────────────┼────────────────────┘
                                       │
    Browser ──HTTP/JSON──> Flask app.py ──predict()──> ml/detect.py
        │                       │
        │                       ├──> prevent.py ──> SQLite alerts / blocked_ips
        │                       └──> db.py ──────> SQLite users / traffic_logs
        │
        └── Chart.js dashboard, live table, alerts, reports, CSV export
```

### Main modules

| File | Responsibility |
|---|---|
| `app.py` | Flask routes, authentication, replay orchestration, JSON/CSV APIs, error handling |
| `db.py` | SQLite connection, schema initialization, metric synchronization |
| `schema.sql` | Canonical database schema and indexes |
| `schmea.sql` | Legacy misspelled schema retained for backwards compatibility |
| `prevent.py` | Confidence-based simulated prevention policy |
| `ml/preprocess.py` | NSL-KDD loading, label mapping, encoder/scaler fitting and transformation |
| `ml/train.py` | Training, holdout evaluation, independent test evaluation, charts and metrics |
| `ml/detect.py` | Lazy artifact loading and online prediction |
| `seed_demo.py` | Idempotent demo account and sample traffic seeding |
| `templates/` | Jinja pages for the console |
| `static/` | CSS, JavaScript and generated evaluation charts |
| `tests/` | Unit and workflow tests |

---

## 3. Technologies

- Python 3.9+ (tested with Python 3.14)
- Flask 3.x and Werkzeug
- Scikit-learn (Decision Tree, Random Forest, metrics, preprocessing)
- XGBoost
- Pandas and NumPy
- Joblib model serialization
- Matplotlib for evaluation charts
- SQLite via Python standard library
- HTML, CSS, JavaScript and Chart.js
- NSL-KDD dataset

---

## 4. Installation

From the project folder:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

The submitted ZIP also contains a pre-built `venv` folder. If it matches your Python version, you can simply activate it instead of recreating it.

On macOS/Linux:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## 5. Dataset information

The project uses the NSL-KDD files in `data/`:

- `data/KDDTrain.txt` — 125,973 raw records used for training.
- `data/KDDTest.txt` — 22,544 raw records used for replay and independent evaluation.
- `data_old/` — original `KDDTrain+.txt` / `KDDTest+.txt` copies retained unchanged.

Each record has 41 network features, an attack label and a difficulty score. The loader removes the difficulty column, normalizes label strings, maps every known attack name to one of five families, drops duplicates and cleans missing values:

| Family | Example attacks |
|---|---|
| Normal | normal |
| DoS | neptune, smurf, back, pod, teardrop, apache2, … |
| Probe | nmap, ipsweep, portsweep, satan, mscan, saint |
| R2L | guess_passwd, ftp_write, imap, spy, warezmaster, … |
| U2R | buffer_overflow, loadmodule, perl, rootkit, xterm, … |

After cleaning, `KDDTrain.txt` contains 125,964 records and the independent `KDDTest.txt` contains 22,541 mapped records.

---

## 6. Model training

```powershell
python ml/train.py
```

The training script:

1. Performs a stratified 80/20 split of `KDDTrain.txt`.
2. Fits categorical mappings and `StandardScaler` **only on the 80% training split**.
3. Trains Decision Tree, Random Forest and XGBoost.
4. Evaluates all models on the untouched 20% holdout split.
5. Evaluates all models again on the full independent `KDDTest.txt` file using the same fitted preprocessing — no refitting or leakage.
6. Saves the Random Forest bundle, `models/metrics.json` and PNG charts in `static/charts/`.

### Measured results from the current artifacts

Holdout split (20% of `KDDTrain.txt`, 25,193 records):

| Model | Accuracy | Weighted Precision | Weighted Recall | Weighted F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Decision Tree | 99.79% | 99.79% | 99.79% | 99.79% | 0.193% |
| Random Forest | 99.90% | 99.91% | 99.90% | 99.90% | 0.074% |
| XGBoost | 99.92% | 99.92% | 99.92% | 99.92% | 0.052% |

Independent NSL-KDD test set (`KDDTest.txt`, 22,541 records):

| Model | Accuracy | Weighted Precision | Weighted Recall | Weighted F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Decision Tree | 72.69% | 70.24% | 72.69% | 68.40% | 3.17% |
| Random Forest | 74.69% | 78.26% | 74.69% | 69.98% | 2.77% |
| XGBoost | 76.43% | 81.94% | 76.43% | 72.27% | 2.95% |

The drop on the independent test set is expected and is reported rather than hidden: NSL-KDD's test set contains attack variants not present in the training split, and rare classes such as R2L/U2R remain difficult. No metric is hard-coded or adjusted to improve appearance.

The full class-wise report, confusion matrices and top-10 Random Forest features are available in `models/metrics.json` and on the **Model Performance** page.

---

## 7. How to run

```powershell
# 1. Activate the environment
.\venv\Scripts\Activate.ps1

# 2. Initialize the database and create tables
python -c "from db import init_db; print(init_db())"

# 3. Optional: seed a demo admin and 60 sample flows
python seed_demo.py

# 4. Start the Flask application
python app.py
```

Open **http://127.0.0.1:5000** in a browser.

### Demo account

`seed_demo.py` creates:

| Field | Value |
|---|---|
| Email | `admin@aiidps.local` |
| Password | `admin123` |

Change the demo password with `AI_IDPS_DEMO_PASSWORD` before seeding if required. You can also register a new account from the login page; the first registered account becomes `admin`.

`seed_demo.py` is idempotent. Use `python seed_demo.py --force` only if you intentionally want another replay batch added.

### Recommended demonstration sequence

1. Log in.
2. Open **Start Monitoring**, choose a batch size and thresholds, then click **Start Monitoring**.
3. Open **Live Monitor** to watch classified records arrive.
4. Open **Dashboard** for KPIs, traffic timeline and attack-family chart.
5. Open **Alerts** and filter by HIGH / MEDIUM / LOW.
6. Open **Blocked IPs** and try Unblock / Re-block.
7. Open **Model Performance** to compare holdout and independent test results.
8. Open **Reports**, select a date range, generate the summary and download CSV.

---

## 8. Configuration

Configuration is read from environment variables:

| Variable | Purpose | Default |
|---|---|---|
| `SECRET_KEY` / `AI_IDPS_SECRET_KEY` | Flask session signing key | Persisted random key in `instance/secret_key` |
| `AI_IDPS_SECRET_KEY_FILE` | Location of generated secret key | `instance/secret_key` |
| `AI_IDPS_DB` | SQLite database path | `idps.db` |
| `AI_IDPS_SCHEMA` | Schema file path | `schema.sql` |
| `AI_IDPS_METRICS` | Metrics file path | `models/metrics.json` |
| `AI_IDPS_TEST_DATA` | Replay dataset path | `data/KDDTest.txt` |
| `AI_IDPS_BLOCK_THRESHOLD` | Initial block threshold | `0.90` |
| `AI_IDPS_LIMIT_THRESHOLD` | Initial rate-limit threshold | `0.60` |
| `AI_IDPS_DISABLE_CSRF` | Disable CSRF checks (tests only) | unset |
| `AI_IDPS_COOKIE_SECURE` | Send session cookie only over HTTPS | unset |
| `FLASK_DEBUG` | Enable Flask debug mode | unset |
| `AI_IDPS_HOST` / `AI_IDPS_PORT` | Bind address and port | `127.0.0.1` / `5000` |

For production, always set a strong `AI_IDPS_SECRET_KEY` and enable `AI_IDPS_COOKIE_SECURE=1` behind HTTPS.

---

## 9. Main APIs

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Database, dataset and model readiness |
| GET | `/api/csrf` | CSRF token for scripted clients |
| POST | `/api/start` | Start replay; accepts `speed_ms`, `batch_size`, thresholds, `reset` |
| POST | `/api/stop` | Stop replay |
| GET | `/api/next` | Process the next batch and return predictions |
| GET | `/api/stats` | Dashboard KPIs, timeline and recent alerts |
| GET | `/api/alerts?severity=HIGH` | Alert list |
| GET | `/api/blocked` | Simulated block list |
| POST | `/api/unblock/<id>` | Mark a block record unblocked |
| POST | `/api/reblock/<id>` | Re-activate a block record |
| GET | `/api/models` | Model metadata and metrics |
| GET | `/api/report?start=YYYY-MM-DD&end=YYYY-MM-DD` | Date-range summary |
| GET | `/api/report/csv?start=...&end=...` | CSV export |

All APIs except `/api/health` and `/api/csrf` require an authenticated session. State-changing APIs require the `X-CSRF-Token` header from the session meta tag or `/api/csrf`.

---

## 10. Tests

```powershell
python -m unittest discover -s tests -v
```

The suite covers:

- registration validation and duplicate accounts;
- login, logout and protected-route redirects;
- all authenticated page renders;
- replay, prediction, prevention bands and dashboard statistics;
- blocked-IP unblock/reblock workflows;
- threshold and date/numeric input validation;
- model page and health endpoint;
- CSRF enforcement;
- prevention policy unit tests;
- consistency of stored evaluation metrics and confusion matrices.

Tests use a temporary SQLite database and a tiny synthetic NSL-KDD-format file, so the project database and datasets are not modified.

---

## 11. Limitations

- The application does not capture live packets and does not enforce real firewall rules.
- Source/destination IP addresses are generated for display; NSL-KDD records do not contain real endpoints.
- Random Forest confidence is the mean tree vote fraction, not a calibrated probability.
- The independent NSL-KDD test set exposes a substantial generalization gap, especially for rare R2L and U2R classes.
- Replay state is process-local and in-memory; restarting the server resets the replay position.
- SQLite is suitable for a single-host demonstration, not multi-user production traffic.
- The first registered user becomes an admin; there is no full RBAC UI beyond role display.
- Alert/blocked-IP management is a database workflow only.
- The dashboard polls APIs rather than using WebSockets.

---

## 12. Screenshots section

Screenshots should be captured after running `python seed_demo.py` and `python app.py`. Suggested captures:

1. **Login page** — `http://127.0.0.1:5000/login`
2. **Security Operations Dashboard** — KPI cards, timeline, attack-family chart and recent alerts.
3. **Traffic Monitoring Configuration** — replay settings and prevention policy.
4. **Live Network Traffic Monitor** — classification, confidence and action columns.
5. **Intrusion Alerts** — HIGH / MEDIUM / LOW filters.
6. **Blocked IP Management** — simulated block list controls.
7. **Model Performance** — holdout and independent test tables plus charts.
8. **Threat Summary Reports** — date range, KPIs and CSV download.

Existing documentation images from the original project are preserved under `docs/extracted_docx/word/media/` and `DOCUMENT/`. Add your own captures to a `screenshots/` folder and reference them here for the final viva report.
