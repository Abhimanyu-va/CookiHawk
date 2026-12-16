"""
CookieGuard SQLite Database Layer
Handles connection management, schema initialization, and isolated sample data seeding.
"""

import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from flask import current_app, g
from werkzeug.security import generate_password_hash


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (seconds precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_offset_iso(minutes: int = 0, seconds: int = 0) -> str:
    """Return a UTC timestamp offset by minutes/seconds in ISO-8601 format."""
    dt = datetime.now(timezone.utc) + timedelta(minutes=minutes, seconds=seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db() -> sqlite3.Connection:
    """Get or create a per-request SQLite connection."""
    if "db" not in g:
        db_path = current_app.config["DATABASE_PATH"]
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        conn = sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        g.db = conn
    return g.db


def close_db(_exc=None) -> None:
    """Close the per-request SQLite connection if opened."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS app_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_hash TEXT UNIQUE NOT NULL,
    masked_ref TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    geo_location TEXT NOT NULL DEFAULT 'Localhost (127.0.0.1)',
    status TEXT NOT NULL DEFAULT 'active',
    risk_score INTEGER NOT NULL DEFAULT 0,
    rotation_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_reason TEXT,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_weight INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    owasp_category TEXT NOT NULL,
    remediation TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    event_source TEXT NOT NULL,
    username TEXT NOT NULL,
    masked_session_ref TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT '',
    geo_location TEXT NOT NULL DEFAULT 'Unknown',
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    detection_reason TEXT NOT NULL,
    triggered_rules TEXT NOT NULL DEFAULT '[]',
    action_taken TEXT NOT NULL,
    scenario_key TEXT,
    is_normal_baseline INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT UNIQUE NOT NULL,
    event_uid TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    event_source TEXT NOT NULL,
    title TEXT NOT NULL,
    username TEXT NOT NULL,
    masked_session_ref TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    action_taken TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_uid TEXT UNIQUE NOT NULL,
    scenario_key TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    expected_detection INTEGER NOT NULL,
    actual_detection INTEGER NOT NULL,
    risk_score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    response_time_ms REAL NOT NULL,
    triggered_rules TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_rate_limits (
    bucket_key TEXT PRIMARY KEY,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    window_start REAL NOT NULL,
    locked_until REAL NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_source ON security_events(event_source);
CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts(status);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON app_sessions(user_id, status);
"""


DEFAULT_RULES = [
    {
        "rule_key": "ip_change",
        "name": "Unexpected IP Address Change",
        "description": "Detects when an active session suddenly sends requests from a different source IP subnet than the login IP.",
        "category": "Session Anomaly",
        "severity": "High",
        "risk_weight": 35,
        "enabled": 1,
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "remediation": "Bind session metadata to client network context, force re-authentication on high-risk IP transitions, and rotate session IDs.",
    },
    {
        "rule_key": "user_agent_change",
        "name": "User-Agent Fingerprint Drift",
        "description": "Flags requests where the browser or OS User-Agent deviates significantly from the session's initial fingerprint.",
        "category": "Session Anomaly",
        "severity": "High",
        "risk_weight": 30,
        "enabled": 1,
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "remediation": "Monitor client fingerprint consistency and trigger step-up verification or session revocation upon mismatch.",
    },
    {
        "rule_key": "concurrent_sessions",
        "name": "Multiple Concurrent Sessions",
        "description": "Detects simultaneous active sessions for the same account exceeding the configured concurrency limit.",
        "category": "Concurrency Abuse",
        "severity": "Medium",
        "risk_weight": 28,
        "enabled": 1,
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "remediation": "Enforce maximum concurrent session limits per user and automatically revoke the oldest session or notify the user.",
    },
    {
        "rule_key": "invalid_session_id",
        "name": "Invalid or Tampered Session Identifier",
        "description": "Identifies malformed, unknown, or cryptographically tampered session cookie signatures.",
        "category": "Cookie Integrity",
        "severity": "Critical",
        "risk_weight": 55,
        "enabled": 1,
        "owasp_category": "A02:2021 Cryptographic Failures",
        "remediation": "Sign session cookies with HMAC-SHA256 or server-side opaque tokens, reject invalid signatures immediately, and alert SOC.",
    },
    {
        "rule_key": "expired_session",
        "name": "Expired Session Token Usage",
        "description": "Flags attempts to reuse a session identifier past its idle or absolute expiration timestamp.",
        "category": "Lifecycle Control",
        "severity": "Medium",
        "risk_weight": 30,
        "enabled": 1,
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "remediation": "Enforce strict server-side expiration checks in addition to cookie Max-Age/Expires attributes.",
    },
    {
        "rule_key": "abnormal_frequency",
        "name": "Abnormal Request Frequency",
        "description": "Detects automated burst traffic or scraping patterns exceeding normal human request cadence.",
        "category": "Behavioral Anomaly",
        "severity": "High",
        "risk_weight": 32,
        "enabled": 1,
        "owasp_category": "A04:2021 Insecure Design",
        "remediation": "Apply per-session rate limiting and sliding-window throttling on sensitive endpoints.",
    },
    {
        "rule_key": "suspicious_auth_activity",
        "name": "Suspicious Authentication Activity",
        "description": "Identifies brute-force login bursts, session fixation patterns, or impossible-travel geolocation shifts.",
        "category": "Authentication Threat",
        "severity": "Critical",
        "risk_weight": 50,
        "enabled": 1,
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "remediation": "Rotate session identifiers on every login/privilege change, apply login rate limiting, and block impossible travel.",
    },
]


DEFAULT_SETTINGS = {
    "threshold_low_max": "24",
    "threshold_medium_max": "49",
    "threshold_high_max": "74",
    "auto_block_threshold": "75",
    "max_concurrent_sessions": "3",
    "abnormal_req_per_min": "60",
    "rate_limit_max_attempts": "5",
    "rate_limit_window_seconds": "300",
    "session_lifetime_minutes": "60",
    "cookie_secure_mode": "0",
    "cookie_httponly_mode": "1",
    "cookie_samesite_mode": "Lax",
}


def init_db(seed_sample: bool = True) -> None:
    """Create database schema and seed initial rules, settings, and demo data if empty."""
    db = get_db()
    db.executescript(SCHEMA_SQL)
    now = utc_now_iso()

    # Seed detection rules idempotently
    for rule in DEFAULT_RULES:
        db.execute(
            """
            INSERT OR IGNORE INTO detection_rules
            (rule_key, name, description, category, severity, risk_weight, enabled, owasp_category, remediation, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rule["rule_key"],
                rule["name"],
                rule["description"],
                rule["category"],
                rule["severity"],
                rule["risk_weight"],
                rule["enabled"],
                rule["owasp_category"],
                rule["remediation"],
                now,
            ),
        )

    # Seed system settings idempotently
    for k, v in DEFAULT_SETTINGS.items():
        db.execute(
            "INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)",
            (k, v, now),
        )

    if seed_sample:
        _seed_demo_data(db)

    db.commit()


def _seed_demo_data(db: sqlite3.Connection) -> None:
    """Seed realistic synthetic sample data if users/events are empty."""
    user_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if user_count == 0:
        now = utc_now_iso()
        demo_users = [
            ("analyst", "analyst@cookieguard.local", "CookieGuard!2026", "lead_analyst"),
            ("secops", "secops@cookieguard.local", "SecOps!2026", "analyst"),
        ]
        for uname, email, pw, role in demo_users:
            db.execute(
                """
                INSERT INTO users (username, email, password_hash, role, created_at, last_login_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (uname, email, generate_password_hash(pw), role, now, now),
            )

    event_count = db.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    if event_count == 0:
        sample_events = [
            # Normal baseline application events (clearly labeled APPLICATION)
            (
                "EVT-BASE-1001",
                utc_offset_iso(minutes=-55),
                "APPLICATION",
                "analyst",
                "cg_app_...91b4",
                "127.0.0.1",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
                "Localhost (127.0.0.1)",
                "USER_LOGIN_SUCCESS",
                "Low",
                5,
                "Normal authenticated session established from trusted localhost interface.",
                json.dumps([]),
                "Allowed",
                None,
                1,
            ),
            (
                "EVT-BASE-1002",
                utc_offset_iso(minutes=-42),
                "APPLICATION",
                "secops",
                "cg_app_...4d20",
                "127.0.0.1",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0",
                "Localhost (127.0.0.1)",
                "SESSION_ROTATED",
                "Low",
                0,
                "Routine cryptographic session identifier rotation completed.",
                json.dumps([]),
                "Allowed",
                None,
                1,
            ),
            (
                "EVT-BASE-1003",
                utc_offset_iso(minutes=-30),
                "APPLICATION",
                "analyst",
                "cg_app_...91b4",
                "127.0.0.1",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
                "Localhost (127.0.0.1)",
                "COOKIE_AUDIT_RUN",
                "Low",
                0,
                "Self-inspection of CookieGuard session cookie flags completed.",
                json.dumps([]),
                "Logged",
                None,
                1,
            ),
            # Synthetic simulated events (clearly labeled SIMULATED)
            (
                "EVT-SIM-2001",
                utc_offset_iso(minutes=-25),
                "SIMULATED",
                "sim_alice",
                "mock_tok_...7a9c",
                "198.51.100.44",
                "curl/8.4.0 (Synthetic-Attacker)",
                "Frankfurt, DE (Simulated)",
                "SESSION_HIJACK_ATTEMPT",
                "Critical",
                90,
                "Unexpected IP subnet change (192.0.2.10 -> 198.51.100.44), User-Agent drift, and impossible geolocation shift.",
                json.dumps(["ip_change", "user_agent_change", "suspicious_auth_activity"]),
                "Session Blocked",
                "session_hijacking",
                0,
            ),
            (
                "EVT-SIM-2002",
                utc_offset_iso(minutes=-18),
                "SIMULATED",
                "sim_bob",
                "mock_tok_...3f11",
                "203.0.113.77",
                "Python-urllib/3.13 (Synthetic-Replay)",
                "Singapore, SG (Simulated)",
                "COOKIE_TAMPER_ATTEMPT",
                "Critical",
                85,
                "Tampered mock HMAC signature and malformed payload detected in synthetic cookie header.",
                json.dumps(["invalid_session_id", "user_agent_change"]),
                "Rejected & Alerted",
                "cookie_tampering",
                0,
            ),
            (
                "EVT-SIM-2003",
                utc_offset_iso(minutes=-10),
                "SIMULATED",
                "sim_charlie",
                "mock_tok_...c82e",
                "192.0.2.88",
                "Mozilla/5.0 (Linux; Android 14) Mobile",
                "London, UK (Simulated)",
                "CONCURRENT_SESSION_ABUSE",
                "High",
                58,
                "4 concurrent synthetic sessions active simultaneously across distinct devices (limit: 3).",
                json.dumps(["concurrent_sessions", "user_agent_change"]),
                "Flagged & Throttled",
                "concurrent_abuse",
                0,
            ),
        ]

        for ev in sample_events:
            db.execute(
                """
                INSERT INTO security_events
                (event_uid, timestamp, event_source, username, masked_session_ref, source_ip,
                 user_agent, geo_location, event_type, severity, risk_score, detection_reason,
                 triggered_rules, action_taken, scenario_key, is_normal_baseline)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ev,
            )

        # Seed matching alerts for high/critical sample events
        sample_alerts = [
            (
                "ALT-2001",
                "EVT-SIM-2001",
                utc_offset_iso(minutes=-25),
                "SIMULATED",
                "Synthetic Session Hijacking Detected",
                "sim_alice",
                "mock_tok_...7a9c",
                "Critical",
                90,
                "Unexpected IP & User-Agent drift during synthetic session hijack lab.",
                "open",
                "Session Blocked",
            ),
            (
                "ALT-2002",
                "EVT-SIM-2002",
                utc_offset_iso(minutes=-18),
                "SIMULATED",
                "Synthetic Cookie Signature Tampering",
                "sim_bob",
                "mock_tok_...3f11",
                "Critical",
                85,
                "HMAC verification failed on synthetic session cookie payload.",
                "open",
                "Rejected & Alerted",
            ),
            (
                "ALT-2003",
                "EVT-SIM-2003",
                utc_offset_iso(minutes=-10),
                "SIMULATED",
                "Synthetic Concurrent Session Abuse",
                "sim_charlie",
                "mock_tok_...c82e",
                "High",
                58,
                "Exceeded maximum concurrent session threshold (4 active).",
                "investigating",
                "Flagged & Throttled",
            ),
        ]
        for al in sample_alerts:
            db.execute(
                """
                INSERT INTO security_alerts
                (alert_uid, event_uid, timestamp, event_source, title, username, masked_session_ref,
                 severity, risk_score, reason, status, action_taken)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                al,
            )

        # Seed initial simulation runs for timeline / coverage baseline
        sample_runs = [
            (
                f"RUN-{uuid.uuid4().hex[:8].upper()}",
                "session_hijacking",
                "Session Hijacking Simulation",
                utc_offset_iso(minutes=-25),
                1,
                1,
                90,
                "Critical",
                4.2,
                json.dumps(["ip_change", "user_agent_change", "suspicious_auth_activity"]),
                "Simulated stolen mock token replayed from 198.51.100.44; Blue Team blocked session.",
            ),
            (
                f"RUN-{uuid.uuid4().hex[:8].upper()}",
                "cookie_tampering",
                "Cookie Tampering Simulation",
                utc_offset_iso(minutes=-18),
                1,
                1,
                85,
                "Critical",
                2.8,
                json.dumps(["invalid_session_id", "user_agent_change"]),
                "Simulated privilege claim modification in mock cookie; HMAC check rejected request.",
            ),
            (
                f"RUN-{uuid.uuid4().hex[:8].upper()}",
                "concurrent_abuse",
                "Concurrent Session Abuse",
                utc_offset_iso(minutes=-10),
                1,
                1,
                58,
                "High",
                3.5,
                json.dumps(["concurrent_sessions", "user_agent_change"]),
                "Simulated 4 simultaneous synthetic sessions; concurrency policy triggered alert.",
            ),
        ]
        for r in sample_runs:
            db.execute(
                """
                INSERT INTO simulation_runs
                (run_uid, scenario_key, scenario_name, timestamp, expected_detection, actual_detection,
                 risk_score, severity, response_time_ms, triggered_rules, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                r,
            )
