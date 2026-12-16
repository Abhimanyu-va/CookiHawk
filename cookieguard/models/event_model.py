"""
Security Event & Alert Model
Handles SIEM-style event logging (strictly separating APPLICATION vs SIMULATED events),
alert generation, filtering, triage updates, and dashboard aggregation queries.
"""

import json
import uuid
from typing import Optional
from cookieguard.database import get_db, utc_now_iso


def log_security_event(
    *,
    event_source: str,
    username: str,
    masked_session_ref: str,
    source_ip: str,
    event_type: str,
    severity: str,
    risk_score: int,
    detection_reason: str,
    action_taken: str,
    user_agent: str = "",
    geo_location: str = "Localhost (127.0.0.1)",
    triggered_rules: Optional[list[str]] = None,
    scenario_key: Optional[str] = None,
    is_normal_baseline: int = 0,
    create_alert: Optional[bool] = None,
    alert_title: Optional[str] = None,
) -> dict:
    """
    Persist a security event in SQLite and optionally create an alert when severity >= Medium
    or risk_score >= 25.
    """
    if event_source not in ("APPLICATION", "SIMULATED"):
        raise ValueError("event_source must be 'APPLICATION' or 'SIMULATED'")

    db = get_db()
    prefix = "EVT-SIM" if event_source == "SIMULATED" else "EVT-APP"
    event_uid = f"{prefix}-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now_iso()
    rules_json = json.dumps(triggered_rules or [])

    db.execute(
        """
        INSERT INTO security_events
        (event_uid, timestamp, event_source, username, masked_session_ref, source_ip,
         user_agent, geo_location, event_type, severity, risk_score, detection_reason,
         triggered_rules, action_taken, scenario_key, is_normal_baseline)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_uid,
            now,
            event_source,
            username,
            masked_session_ref,
            source_ip,
            user_agent[:240],
            geo_location,
            event_type,
            severity,
            max(0, min(100, int(risk_score))),
            detection_reason,
            rules_json,
            action_taken,
            scenario_key,
            is_normal_baseline,
        ),
    )

    should_alert = create_alert if create_alert is not None else (risk_score >= 25 or severity in ("Medium", "High", "Critical"))
    if should_alert:
        alert_uid = f"ALT-{uuid.uuid4().hex[:8].upper()}"
        title = alert_title or f"{event_type.replace('_', ' ').title()} ({event_source})"
        db.execute(
            """
            INSERT INTO security_alerts
            (alert_uid, event_uid, timestamp, event_source, title, username,
             masked_session_ref, severity, risk_score, reason, status, action_taken)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (
                alert_uid,
                event_uid,
                now,
                event_source,
                title,
                username,
                masked_session_ref,
                severity,
                max(0, min(100, int(risk_score))),
                detection_reason,
                action_taken,
            ),
        )

    db.commit()
    row = db.execute("SELECT * FROM security_events WHERE event_uid = ?", (event_uid,)).fetchone()
    return _row_to_event(row)


def _row_to_event(row) -> dict:
    d = dict(row)
    try:
        d["triggered_rules"] = json.loads(d.get("triggered_rules") or "[]")
    except json.JSONDecodeError:
        d["triggered_rules"] = []
    return d


def query_security_events(
    *,
    search: str = "",
    severity: str = "",
    event_source: str = "",
    event_type: str = "",
    limit: int = 200,
) -> list[dict]:
    """Filter SIEM security events by search text, severity, source, and type."""
    sql = "SELECT * FROM security_events"
    clauses = []
    params: list = []

    if search:
        like = f"%{search.strip()}%"
        clauses.append(
            "(event_uid LIKE ? OR username LIKE ? OR source_ip LIKE ? OR event_type LIKE ? OR detection_reason LIKE ? OR masked_session_ref LIKE ?)"
        )
        params.extend([like, like, like, like, like, like])
    if severity and severity.lower() != "all":
        clauses.append("severity = ?")
        params.append(severity)
    if event_source and event_source.upper() != "ALL":
        clauses.append("event_source = ?")
        params.append(event_source.upper())
    if event_type and event_type.lower() != "all":
        clauses.append("event_type = ?")
        params.append(event_type)

    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    params.append(limit)

    rows = get_db().execute(sql, params).fetchall()
    return [_row_to_event(r) for r in rows]


def list_security_alerts(status: str = "", severity: str = "", event_source: str = "") -> list[dict]:
    """List security alerts ordered by recency."""
    sql = "SELECT * FROM security_alerts"
    clauses = []
    params: list = []
    if status and status.lower() != "all":
        clauses.append("status = ?")
        params.append(status.lower())
    if severity and severity.lower() != "all":
        clauses.append("severity = ?")
        params.append(severity)
    if event_source and event_source.upper() != "ALL":
        clauses.append("event_source = ?")
        params.append(event_source.upper())
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY timestamp DESC, id DESC"
    rows = get_db().execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def update_alert_status(alert_uid: str, new_status: str) -> bool:
    """Update alert triage status ('open', 'investigating', 'resolved', 'dismissed')."""
    if new_status not in ("open", "investigating", "resolved", "dismissed"):
        return False
    db = get_db()
    cur = db.execute(
        "UPDATE security_alerts SET status = ? WHERE alert_uid = ?",
        (new_status, alert_uid),
    )
    db.commit()
    return cur.rowcount > 0


def get_dashboard_metrics() -> dict:
    """Compute real-time KPIs and chart datasets for the Overview Dashboard."""
    db = get_db()

    active_sessions = db.execute(
        "SELECT COUNT(*) FROM app_sessions WHERE status = 'active'"
    ).fetchone()[0]
    suspicious_sessions = db.execute(
        "SELECT COUNT(*) FROM app_sessions WHERE status = 'active' AND risk_score >= 25"
    ).fetchone()[0]
    blocked_sessions = db.execute(
        "SELECT COUNT(*) FROM app_sessions WHERE status IN ('blocked', 'revoked')"
    ).fetchone()[0]
    blocked_sim_events = db.execute(
        "SELECT COUNT(*) FROM security_events WHERE event_source = 'SIMULATED' AND (action_taken LIKE '%Block%' OR action_taken LIKE '%Reject%')"
    ).fetchone()[0]

    open_alerts = db.execute(
        "SELECT COUNT(*) FROM security_alerts WHERE status IN ('open', 'investigating')"
    ).fetchone()[0]
    total_alerts = db.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0]
    simulated_attacks = db.execute("SELECT COUNT(*) FROM simulation_runs").fetchone()[0]

    # Severity breakdown across all events
    sev_rows = db.execute(
        "SELECT severity, COUNT(*) as cnt FROM security_events GROUP BY severity"
    ).fetchall()
    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for r in sev_rows:
        if r["severity"] in severity_counts:
            severity_counts[r["severity"]] = r["cnt"]

    # Attack distribution by scenario_key / event_type
    dist_rows = db.execute(
        """
        SELECT COALESCE(scenario_key, event_type) AS label, COUNT(*) as cnt
        FROM security_events
        WHERE event_source = 'SIMULATED'
        GROUP BY COALESCE(scenario_key, event_type)
        ORDER BY cnt DESC
        """
    ).fetchall()
    attack_distribution = [{"label": r["label"], "count": r["cnt"]} for r in dist_rows]

    # Recent timeline (last 12 events reversed chronologically for chart)
    recent_rows = db.execute(
        """
        SELECT event_uid, timestamp, event_source, event_type, severity, risk_score, username, action_taken
        FROM security_events
        ORDER BY timestamp DESC, id DESC
        LIMIT 12
        """
    ).fetchall()
    recent_events = [dict(r) for r in recent_rows]

    # Compute overall security score (0-100) from enabled rules, cookie posture, and unresolved critical app alerts
    rules_total = db.execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0] or 1
    rules_enabled = db.execute("SELECT COUNT(*) FROM detection_rules WHERE enabled = 1").fetchone()[0]
    rule_factor = (rules_enabled / rules_total) * 55.0

    # Detection coverage factor from simulation runs
    sim_total = db.execute("SELECT COUNT(*) FROM simulation_runs WHERE expected_detection = 1").fetchone()[0]
    sim_detected = db.execute(
        "SELECT COUNT(*) FROM simulation_runs WHERE expected_detection = 1 AND actual_detection = 1"
    ).fetchone()[0]
    coverage_factor = ((sim_detected / sim_total) * 30.0) if sim_total > 0 else 25.0

    # Active unresolved application risk penalty
    app_open_crit = db.execute(
        "SELECT COUNT(*) FROM security_alerts WHERE event_source = 'APPLICATION' AND status = 'open' AND severity IN ('High', 'Critical')"
    ).fetchone()[0]
    base_hygiene = 15.0 - min(15.0, app_open_crit * 5.0)
    overall_score = max(0, min(100, round(rule_factor + coverage_factor + base_hygiene)))

    # Risk score distribution buckets for Session Risk Analytics
    risk_buckets = {
        "Low (0-24)": db.execute("SELECT COUNT(*) FROM security_events WHERE risk_score <= 24").fetchone()[0],
        "Medium (25-49)": db.execute("SELECT COUNT(*) FROM security_events WHERE risk_score BETWEEN 25 AND 49").fetchone()[0],
        "High (50-74)": db.execute("SELECT COUNT(*) FROM security_events WHERE risk_score BETWEEN 50 AND 74").fetchone()[0],
        "Critical (75-100)": db.execute("SELECT COUNT(*) FROM security_events WHERE risk_score >= 75").fetchone()[0],
    }

    return {
        "active_sessions": active_sessions,
        "suspicious_sessions": suspicious_sessions,
        "security_alerts": open_alerts,
        "total_alerts": total_alerts,
        "simulated_attacks": simulated_attacks,
        "blocked_sessions": blocked_sessions + blocked_sim_events,
        "blocked_real_sessions": blocked_sessions,
        "overall_security_score": overall_score,
        "severity_counts": severity_counts,
        "attack_distribution": attack_distribution,
        "risk_buckets": risk_buckets,
        "recent_events": recent_events,
    }
