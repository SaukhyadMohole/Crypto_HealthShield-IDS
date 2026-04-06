# Real-Time Hybrid Intrusion Detection System (IDS)
## Healthcare Data Protection using Signature Rules & Anomaly Detection

A full-stack **Hybrid IDS** that combines **signature-based rule matching** with **ML-powered anomaly detection** (IsolationForest) to protect healthcare data in real time. Features a premium dark-mode web dashboard with live simulation, animated stats, and colour-coded alerts.

---

## Features

| Layer | What it does |
|-------|-------------|
| **Signature Engine** | Detects brute-force logins, restricted-resource access, and data-exfiltration spikes using configurable threshold rules. |
| **Anomaly Detector** | IsolationForest trained on healthcare-activity features (`login_attempts`, `session_duration`, `data_access_frequency`) flags statistically unusual behaviour. |
| **Hybrid Decision** | Rules fire first (high confidence); ML catches novel attacks the rules miss. |
| **Real-Time Simulator** | Generates realistic doctor / nurse / admin traffic with ~30 % injected attack patterns. |
| **Web Dashboard** | Live stats, scrolling alert panel, and a sortable log table — all via vanilla JS. |

---

## Architecture

```
┌─────────────────────────────────────────────────┐
│                  FRONTEND                       │
│   index.html  ·  style.css  ·  script.js        │
│   (dark-mode dashboard, fetch API, animations)  │
└────────────────────┬────────────────────────────┘
                     │  REST (JSON)
┌────────────────────▼────────────────────────────┐
│                 FLASK API (app.py)               │
│  GET /simulate  ·  POST /analyze  ·  GET /alerts │
└──┬──────────────┬─────────────────┬─────────────┘
   │              │                 │
   ▼              ▼                 ▼
simulator.py   rules.py         model.py
(log gen)      (signatures)     (IsolationForest)
                                    │
                                    ▼
                              dataset/
                        (synthetic CSV, auto-gen)
```

---

## Project Structure

```
project/
├── backend/
│   ├── __init__.py       # package marker
│   ├── app.py            # Flask REST API + frontend serving
│   ├── model.py          # IsolationForest anomaly detector
│   ├── rules.py          # Signature-based rule engine
│   ├── simulator.py      # Healthcare log generator
│   ├── storage.py        # Thread-safe in-memory alert store
│   └── config.py         # All tuneable parameters
│
├── frontend/
│   ├── index.html        # Dashboard page
│   ├── style.css         # Dark-mode styles
│   └── script.js         # Fetch + DOM logic
│
├── dataset/              # Auto-generated on first run
│   └── synthetic_healthcare.csv
│
├── requirements.txt
└── README.md
```

---

## Dataset

On first startup the system looks for `dataset/nsl_kdd.csv`.  
If not found, it **auto-generates** a synthetic dataset (`400 rows`) with:

- **~85 % normal** traffic (low login attempts, moderate sessions, low access frequency)
- **~15 % anomalous** traffic (high logins, long sessions, extreme access rates)

The CSV columns match the ML feature set:

| Column | Normal range | Anomaly range |
|--------|-------------|--------------|
| `login_attempts` | 0 – 2 | 5 – 20 |
| `session_duration` | 10 – 120 s | 200 – 600 s |
| `data_access_frequency` | 1 – 25 | 60 – 150 |

---

## How to Run

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Start the server

```bash
python -m backend.app
```

### 3. Open the dashboard

Navigate to **http://localhost:5000** in your browser.

---

## API Reference

### `POST /analyze`

Analyse a single log entry.

**Request:**
```json
{
  "user_id": "U123",
  "role": "doctor",
  "login_attempts": 3,
  "session_duration": 120,
  "data_access_frequency": 25,
  "resource_accessed": "patient_records"
}
```

**Response:**
```json
{
  "status": "Normal",
  "type": "None",
  "severity": "Low",
  "reason": "No threats detected.",
  "ml_score": 0.1234,
  "input": { "…original log…" }
}
```

**Attack example:**
```bash
curl -X POST http://localhost:5000/analyze \
  -H "Content-Type: application/json" \
  -d '{"user_id":"U999","role":"nurse","login_attempts":10,"session_duration":5,"data_access_frequency":3,"resource_accessed":"patient_records"}'
```

```json
{
  "status": "Attack",
  "type": "Signature",
  "severity": "High",
  "reason": "Excessive login attempts (10) exceed threshold (3). Possible brute-force attack."
}
```

### `GET /simulate`

Returns a batch of 10 simulated healthcare logs.

```bash
curl http://localhost:5000/simulate
```

### `GET /alerts`

Returns all stored alerts (newest first).

```bash
curl http://localhost:5000/alerts
```

### `POST /alerts/clear`

Clears all stored alerts.

```bash
curl -X POST http://localhost:5000/alerts/clear
```

---

## Sample Outputs

### Normal Activity
```json
{
  "status": "Normal",
  "type": "None",
  "severity": "Low",
  "reason": "No threats detected.",
  "ml_score": 0.0872
}
```

### Signature Attack (Brute-Force)
```json
{
  "status": "Attack",
  "type": "Signature",
  "severity": "High",
  "reason": "Excessive login attempts (8) exceed threshold (3). Possible brute-force attack."
}
```

### Signature Attack (Restricted Resource)
```json
{
  "status": "Attack",
  "type": "Signature",
  "severity": "High",
  "reason": "Unauthorized access to restricted resource 'admin_panel' by role 'nurse'."
}
```

### Anomaly Attack (ML)
```json
{
  "status": "Attack",
  "type": "Anomaly",
  "severity": "Medium",
  "reason": "ML model flagged anomalous behaviour (score=-0.2341). Unusual combination of login_attempts=2, session_duration=450, data_access_frequency=95."
}
```

---

## Configuration

All thresholds live in `backend/config.py`:

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `MAX_FAILED_LOGINS` | 3 | Signature rule threshold |
| `REQUEST_RATE_SPIKE` | 50 | Data-access frequency threshold |
| `CONTAMINATION` | 0.15 | IsolationForest anomaly fraction |
| `N_ESTIMATORS` | 120 | Number of trees |
| `SIMULATION_BATCH_SIZE` | 10 | Logs per /simulate call |

---

## Tech Stack

- **Backend:** Python 3.10+, Flask
- **ML:** scikit-learn (IsolationForest), NumPy, Pandas
- **Frontend:** HTML5, CSS3 (vanilla), JavaScript (vanilla)
- **Dataset:** Auto-generated synthetic CSV (or user-supplied NSL-KDD)

---

## License

MIT — use freely for academic and research purposes.
