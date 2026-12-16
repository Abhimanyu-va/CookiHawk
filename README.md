# CookieGuard — Session Security & Attack Simulation Platform

**Author:** Abhimannyu V A  
**Stack:** Python 3.13 • Flask • SQLite • Bootstrap 5 • Chart.js • fpdf2 • Pytest

CookieGuard is an isolated local cybersecurity training and engineering platform that demonstrates both **offensive session attack concepts (Red Team)** and **defensive detection, cookie hardening, and validation controls (Blue & Purple Team)** without ever touching real browser cookies, external websites, or live credentials.

---

## Key Capabilities

1. **Security Operations Overview Dashboard**
   - Live KPIs: Active Sessions, Suspicious Sessions, Open Security Alerts, Simulated Attacks, Blocked Sessions, and Overall Security Score (`0–100`).
   - Interactive Chart.js visualizations: Real-Time Activity Timeline, Attack Distribution, and Session Risk Analytics.
   - Animated Live Security Event Feed clearly distinguishing `APPLICATION` vs `SIMULATED` telemetry.

2. **Red Team – Attack Simulation Lab (8 Synthetic Scenarios)**
   - Session Hijacking Simulation
   - Session Replay Simulation
   - Session Fixation Simulation
   - Cookie Tampering Simulation
   - Expired Session Simulation
   - Concurrent Session Abuse
   - Suspicious Device Change
   - Abnormal Geolocation Change
   - Includes animated 4-stage attack flow, mock token references (`mock_tok_...`), expected vs. actual detection comparison, severity classification, and mitigations.

3. **Blue Team – Rule-Based Detection & Risk Scoring Engine**
   - Detects unexpected IP changes, User-Agent drift, concurrent session abuse, invalid/tampered session identifiers, expired session usage, abnormal request frequency, and suspicious authentication / impossible travel.
   - Configurable `0–100` risk scoring (`0–24` Low, `25–49` Medium, `50–74` High, `75–100` Critical) with transparent per-rule reasons.

4. **Cookie Security Analyser**
   - Audits cookies issued by CookieGuard itself across `HttpOnly`, `Secure`, `SameSite`, `Expiration`, `Domain`, and `Path`.
   - Assigns letter grades (`A`–`F`), explains risks, recommends remediations, includes a What-If Hardening Simulator, and **never displays raw authentication tokens**.

5. **Purple Team – Security Validation**
   - Measures total scenarios, detected vs. missed scenarios, detection coverage %, False Positive Rate (FPR) across labelled normal baseline events, average response latency, and Before/After remediation comparison.
   - Live rule toggles immediately recalculate coverage and missed detections.

6. **Session Management & Authentication Security**
   - Registration and login with salted password hashing (`Werkzeug`), per-session CSRF tokens, SQLite-backed authentication rate limiting, session rotation, individual session revocation, automatic expiration, and **Logout All Devices**.

7. **SIEM Event Logs & PDF Incident Report Generator**
   - Searchable and filterable SIEM event viewer with **CSV** and **JSON** exports.
   - Downloadable enterprise **PDF Incident Report** covering Executive Summary, Simulation Results, Security Findings, Risk Classification, Detection Coverage, Remediations, and OWASP Top 10 (2021) categories.

---

## System Architecture

```mermaid
flowchart TB
    Browser["Local Analyst Browser (127.0.0.1)"] -->|HTTPS/HTTP + CSRF Token| Flask["Flask Application Factory (cookieguard/__init__.py)"]

    subgraph Core["Application & Auth Security"]
        AuthBP["Auth Blueprint (/login, /register, /logout, /logout-all)"]
        PagesBP["Pages Blueprint (10 SOC Views)"]
        APIBP["REST API Blueprint (/api/*)"]
        AuthSec["Auth Security (CSRF, Rate Limiter, Session Middleware)"]
    end

    Flask --> AuthBP
    Flask --> PagesBP
    Flask --> APIBP
    Flask --> AuthSec

    subgraph Engines["Security & Simulation Engines"]
        RedTeam["Red Team Lab (8 Synthetic Scenarios, Mock Tokens Only)"]
        BlueTeam["Blue Team Engine (7 Configurable Rules, 0-100 Risk Scoring)"]
        PurpleTeam["Purple Team Validation (Coverage %, FPR, Before/After)"]
        CookieAnal["Cookie Security Analyser (A-F Grading, Masked Cookies)"]
        PDFGen["PDF Incident Report Generator (fpdf2 + OWASP Mapping)"]
    end

    APIBP --> RedTeam
    APIBP --> BlueTeam
    APIBP --> PurpleTeam
    APIBP --> CookieAnal
    APIBP --> PDFGen
    RedTeam -->|Synthetic Telemetry| BlueTeam
    PurpleTeam -->|Evaluates Attacks + Normal Baseline| BlueTeam

    DB[("SQLite Database (instance/cookieguard.db)")]
    AuthSec --> DB
    BlueTeam --> DB
    RedTeam --> DB
    APIBP --> DB
```

### Isolation Boundary: Real Sessions vs. Synthetic Simulations

```mermaid
flowchart LR
    RealUser["Real App Session (app_sessions table)"] -->|SHA-256 Hash + cg_app_...xxxx| AppEvents["security_events (event_source = APPLICATION)"]
    SimEngine["Red Team Simulator (mock_tok_...xxxx)"] -->|No real cookies / No external targets| SimEvents["security_events (event_source = SIMULATED)"]
    AppEvents --> SIEM["SIEM Log Viewer & Alerts"]
    SimEvents --> SIEM
```

---

## Windows PowerShell Installation & Run Guide

> Tested on **Windows** with **Python 3.13**.

1. **Open Windows PowerShell** in the project directory:
   ```powershell
   cd C:\CyberSecurity\Project
   ```

2. **Create and activate a Python 3.13 virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure environment variables:**
   ```powershell
   Copy-Item .env.example .env
   ```
   *(Optional)* Generate a random `SECRET_KEY` and place it in `.env`:
   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

5. **Run CookieGuard locally (bound to `127.0.0.1:5000` by default):**
   ```powershell
   python app.py
   ```

6. **Open in your browser:**
   Navigate to `http://127.0.0.1:5000`

   **Seeded Local Lab Credentials:**
   - Username: `analyst`
   - Password: `CookieGuard!2026`

---

## Running Automated Tests

Run the full `pytest` suite covering authentication, CSRF, rate limiting, session rotation/revocation, cookie grading, Red Team scenarios, Blue Team scoring, Purple Team validation, SIEM exports, and PDF report generation:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Project Structure

```text
CookieGuard/
├── app.py                        # Localhost Flask entry point
├── config.py                     # App, cookie, and rate-limit configuration
├── requirements.txt              # Python 3.13 dependencies
├── .env.example                  # Sample environment configuration
├── .gitignore
├── README.md
├── cookieguard/
│   ├── __init__.py               # Flask app factory, CSRF, security headers
│   ├── database.py               # SQLite schema & sample data seeder
│   ├── models/
│   │   ├── user.py               # Password hashing & user store
│   │   ├── session_model.py      # Session rotation, expiry, revocation, masking
│   │   ├── event_model.py        # SIEM events, alerts, dashboard aggregations
│   │   └── rule_model.py         # Blue Team rules, settings, simulation runs
│   ├── security/
│   │   ├── auth_security.py      # CSRF, rate limiting, session validation
│   │   ├── cookie_analyser.py    # Self-cookie attribute inspection & A-F grading
│   │   └── detection_engine.py   # Rule-based anomaly detection & 0-100 risk score
│   ├── simulation/
│   │   ├── red_team.py           # 8 synthetic attack scenarios (mock tokens only)
│   │   └── purple_team.py        # Coverage, FPR, and before/after validation
│   ├── reporting/
│   │   └── pdf_report.py         # Enterprise PDF incident report builder
│   ├── routes/
│   │   ├── auth.py               # Auth & logout-all routes
│   │   ├── pages.py              # 10 sidebar HTML views
│   │   └── api.py                # REST APIs & CSV/JSON/PDF endpoints
│   ├── templates/                # Bootstrap 5 dark-theme Jinja2 templates
│   └── static/                   # Custom SOC CSS & modular JavaScript
└── tests/                        # Automated pytest suite
```

---

## Ethical & Safety Boundaries

- **Localhost Only:** Binds strictly to `127.0.0.1` by default.
- **No External Targets:** Never probes or replays tokens against external applications.
- **No Raw Token Exposure:** Real session IDs are hashed with SHA-256 before storage and masked (`cg_app_...xxxx`) across all logs, UI views, and exports.
- **Synthetic Simulation Isolation:** All Red Team scenarios generate mock tokens (`mock_tok_...xxxx`) and tag every generated event as `SIMULATED`.
