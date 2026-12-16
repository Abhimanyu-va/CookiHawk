"""
JSON API Blueprint
Provides REST endpoints for dashboard telemetry, sessions, cookie analysis,
Red/Blue/Purple team engines, SIEM logs, alerts, settings, and PDF reports.
"""

import csv
import io
import json
from flask import Blueprint, Response, g, jsonify, request, session
from cookieguard.models.event_model import (
    get_dashboard_metrics,
    list_security_alerts,
    log_security_event,
    query_security_events,
    update_alert_status,
)
from cookieguard.models.rule_model import (
    get_all_settings,
    list_detection_rules,
    list_simulation_runs,
    update_detection_rule,
    update_settings,
)
from cookieguard.models.session_model import (
    get_session_by_id,
    list_sessions,
    revoke_all_user_sessions,
    revoke_session_by_id,
    rotate_app_session,
)
from cookieguard.reporting.pdf_report import build_incident_report_pdf
from cookieguard.security.auth_security import get_client_ip, login_required
from cookieguard.security.cookie_analyser import (
    analyse_cookie_policy,
    inspect_own_application_cookies,
)
from cookieguard.security.detection_engine import evaluate_telemetry
from cookieguard.simulation.purple_team import run_purple_team_validation
from cookieguard.simulation.red_team import list_scenarios, run_simulation_scenario

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/health", methods=["GET"])
def health():
    """Unauthenticated localhost health probe."""
    return jsonify({"status": "ok", "service": "CookieGuard"})


@api_bp.route("/dashboard/metrics", methods=["GET"])
@login_required
def dashboard_metrics():
    """Return real-time KPIs and Chart.js datasets for the Overview Dashboard."""
    return jsonify(get_dashboard_metrics())


# ---------------------------------------------------------------------------
# Phase 2: Cookie Security Analyser Endpoints
# ---------------------------------------------------------------------------

@api_bp.route("/cookies/analyse", methods=["GET"])
@login_required
def analyse_cookies():
    """Inspect cookies issued by CookieGuard itself (never displays raw tokens)."""
    result = inspect_own_application_cookies()
    return jsonify(result)


@api_bp.route("/cookies/simulate-policy", methods=["POST"])
@login_required
def simulate_cookie_policy():
    """Evaluate a what-if cookie attribute configuration from A to F."""
    payload = request.get_json(silent=True) or {}
    policy = {
        "name": "cookieguard_session",
        "httponly": bool(payload.get("httponly", True)),
        "secure": bool(payload.get("secure", True)),
        "samesite": str(payload.get("samesite", "Strict")),
        "lifetime_minutes": int(payload.get("lifetime_minutes", 30)),
        "domain": (payload.get("domain") or "").strip() or None,
        "path": (payload.get("path") or "/").strip() or "/",
    }
    return jsonify(analyse_cookie_policy(policy))


# ---------------------------------------------------------------------------
# Phase 2: Session Management Endpoints
# ---------------------------------------------------------------------------

@api_bp.route("/sessions", methods=["GET"])
@login_required
def get_sessions():
    """List application sessions with current-session indicator (masked refs only)."""
    include_inactive = request.args.get("include_inactive", "1") == "1"
    user = g.current_user
    # Analysts see all sessions if lead_analyst, otherwise their own sessions
    target_user_id = None if user["role"] == "lead_analyst" else user["id"]
    rows = list_sessions(user_id=target_user_id, include_inactive=include_inactive)
    current_id = g.current_app_session["id"] if g.current_app_session else None
    for r in rows:
        r["is_current"] = (r["id"] == current_id)
    return jsonify({"sessions": rows, "current_session_id": current_id})


@api_bp.route("/sessions/rotate", methods=["POST"])
@login_required
def rotate_session():
    """Rotate the current authenticated session identifier safely."""
    raw_token = session.get("app_session_token")
    settings = get_all_settings()
    lifetime = int(settings.get("session_lifetime_minutes", "60"))
    rotated = rotate_app_session(raw_token, lifetime_minutes=lifetime)
    if not rotated:
        return jsonify({"error": "Active session could not be rotated."}), 400

    new_raw, updated_sess = rotated
    session["app_session_token"] = new_raw
    session.modified = True

    log_security_event(
        event_source="APPLICATION",
        username=g.current_user["username"],
        masked_session_ref=updated_sess["masked_ref"],
        source_ip=get_client_ip(),
        user_agent=request.headers.get("User-Agent", "Unknown"),
        event_type="SESSION_ROTATED",
        severity="Low",
        risk_score=0,
        detection_reason=f"Cryptographic session rotation #{updated_sess['rotation_count']} completed.",
        triggered_rules=[],
        action_taken="Session Rotated",
        is_normal_baseline=1,
        create_alert=False,
    )
    return jsonify({"message": "Session identifier rotated successfully.", "session": updated_sess})


@api_bp.route("/sessions/<int:session_id>/revoke", methods=["POST"])
@login_required
def revoke_session(session_id: int):
    """Revoke an individual session by ID."""
    target = get_session_by_id(session_id)
    if not target:
        return jsonify({"error": "Session not found."}), 404

    user = g.current_user
    if target["user_id"] != user["id"] and user["role"] != "lead_analyst":
        return jsonify({"error": "Forbidden: cannot revoke another user's session."}), 403

    ok = revoke_session_by_id(session_id, reason=f"Revoked by {user['username']}")
    if not ok:
        return jsonify({"error": "Session is already inactive."}), 400

    log_security_event(
        event_source="APPLICATION",
        username=target["username"],
        masked_session_ref=target["masked_ref"],
        source_ip=get_client_ip(),
        user_agent=request.headers.get("User-Agent", "Unknown"),
        event_type="SESSION_REVOKED",
        severity="Low",
        risk_score=10,
        detection_reason=f"Individual session {target['masked_ref']} revoked by {user['username']}.",
        triggered_rules=[],
        action_taken="Session Revoked",
        create_alert=False,
    )
    revoked_current = bool(g.current_app_session and g.current_app_session["id"] == session_id)
    if revoked_current:
        session.clear()
    return jsonify({"message": "Session revoked.", "revoked_current": revoked_current})


@api_bp.route("/sessions/revoke-all", methods=["POST"])
@login_required
def revoke_all_sessions():
    """Logout from all devices for the current user."""
    user = g.current_user
    sess = g.current_app_session
    count = revoke_all_user_sessions(user["id"], reason="Logout from all devices via API")
    log_security_event(
        event_source="APPLICATION",
        username=user["username"],
        masked_session_ref=sess["masked_ref"] if sess else "unknown",
        source_ip=get_client_ip(),
        user_agent=request.headers.get("User-Agent", "Unknown"),
        event_type="LOGOUT_ALL_DEVICES",
        severity="Low",
        risk_score=10,
        detection_reason=f"All active sessions ({count}) terminated via Logout All Devices.",
        triggered_rules=[],
        action_taken="All Sessions Revoked",
        create_alert=False,
    )
    session.clear()
    return jsonify({"message": f"Revoked {count} active session(s).", "count": count})


# ---------------------------------------------------------------------------
# Phase 3: Red Team – Attack Simulation Lab Endpoints
# ---------------------------------------------------------------------------

@api_bp.route("/red-team/scenarios", methods=["GET"])
@login_required
def red_team_scenarios():
    """List all 8 isolated synthetic Red Team attack scenarios."""
    return jsonify({"scenarios": list_scenarios()})


@api_bp.route("/red-team/run", methods=["POST"])
@login_required
def red_team_run():
    """Execute one synthetic attack scenario using mock tokens exclusively."""
    payload = request.get_json(silent=True) or {}
    scenario_key = (payload.get("scenario_key") or "").strip()
    if not scenario_key:
        return jsonify({"error": "scenario_key is required."}), 400
    try:
        result = run_simulation_scenario(scenario_key, persist=True)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@api_bp.route("/red-team/history", methods=["GET"])
@login_required
def red_team_history():
    """Return recent simulation runs."""
    return jsonify({"runs": list_simulation_runs(limit=30)})


# ---------------------------------------------------------------------------
# Phase 4: Blue Team – Detection Engine Endpoints
# ---------------------------------------------------------------------------

@api_bp.route("/blue-team/rules", methods=["GET"])
@login_required
def blue_team_rules():
    """Return all configurable Blue Team detection rules and risk thresholds."""
    return jsonify({
        "rules": list_detection_rules(),
        "settings": get_all_settings(),
    })


@api_bp.route("/blue-team/rules/<rule_key>", methods=["PUT"])
@login_required
def blue_team_update_rule(rule_key: str):
    """Enable/disable a detection rule or update its 0-100 risk weight."""
    payload = request.get_json(silent=True) or {}
    enabled = payload.get("enabled") if "enabled" in payload else None
    risk_weight = payload.get("risk_weight") if "risk_weight" in payload else None
    updated = update_detection_rule(rule_key, enabled=enabled, risk_weight=risk_weight)
    if not updated:
        return jsonify({"error": f"Rule '{rule_key}' not found."}), 404
    return jsonify({"rule": updated})


@api_bp.route("/blue-team/evaluate", methods=["POST"])
@login_required
def blue_team_evaluate():
    """Evaluate a synthetic telemetry event against active Blue Team rules."""
    payload = request.get_json(silent=True) or {}
    result = evaluate_telemetry(payload, persist_rules_lookup=True)
    return jsonify(result)


# ---------------------------------------------------------------------------
# Phase 5: Purple Team Validation, SIEM Logs, Alerts, Settings & PDF Reports
# ---------------------------------------------------------------------------

@api_bp.route("/purple-team/validate", methods=["GET"])
@login_required
def purple_team_validate():
    """Run live Purple Team validation across attack scenarios and labelled normal events."""
    return jsonify(run_purple_team_validation())


@api_bp.route("/alerts", methods=["GET"])
@login_required
def get_alerts():
    """List security alerts with optional status/severity/source filters."""
    status = request.args.get("status", "")
    severity = request.args.get("severity", "")
    source = request.args.get("event_source", "")
    return jsonify({"alerts": list_security_alerts(status=status, severity=severity, event_source=source)})


@api_bp.route("/alerts/<alert_uid>", methods=["PUT"])
@login_required
def patch_alert(alert_uid: str):
    """Update triage status of a security alert."""
    payload = request.get_json(silent=True) or {}
    new_status = (payload.get("status") or "").strip().lower()
    if not update_alert_status(alert_uid, new_status):
        return jsonify({"error": "Invalid alert UID or status."}), 400
    return jsonify({"alert_uid": alert_uid, "status": new_status})


@api_bp.route("/logs", methods=["GET"])
@login_required
def get_logs():
    """Search and filter SIEM security event logs."""
    events = query_security_events(
        search=request.args.get("search", ""),
        severity=request.args.get("severity", ""),
        event_source=request.args.get("event_source", ""),
        event_type=request.args.get("event_type", ""),
        limit=int(request.args.get("limit", "200")),
    )
    return jsonify({"events": events})


@api_bp.route("/logs/export", methods=["GET"])
@login_required
def export_logs():
    """Export filtered SIEM security event logs as CSV or JSON."""
    fmt = (request.args.get("format") or "json").strip().lower()
    events = query_security_events(
        search=request.args.get("search", ""),
        severity=request.args.get("severity", ""),
        event_source=request.args.get("event_source", ""),
        event_type=request.args.get("event_type", ""),
        limit=1000,
    )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Timestamp",
            "Event ID",
            "Event Source",
            "Username",
            "Masked Session Ref",
            "Source IP",
            "Event Type",
            "Severity",
            "Risk Score",
            "Detection Reason",
            "Action Taken",
        ])
        for ev in events:
            writer.writerow([
                ev["timestamp"],
                ev["event_uid"],
                ev["event_source"],
                ev["username"],
                ev["masked_session_ref"],
                ev["source_ip"],
                ev["event_type"],
                ev["severity"],
                ev["risk_score"],
                ev["detection_reason"],
                ev["action_taken"],
            ])
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=cookieguard_security_logs.csv"},
        )

    return Response(
        json.dumps({"exported_count": len(events), "events": events}, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=cookieguard_security_logs.json"},
    )


@api_bp.route("/reports/preview", methods=["GET"])
@login_required
def report_preview():
    """Return structured JSON summary of what the PDF Incident Report will include."""
    return jsonify({
        "metrics": get_dashboard_metrics(),
        "purple_team": run_purple_team_validation(),
        "cookie_audit": inspect_own_application_cookies(),
        "alerts": list_security_alerts()[:10],
        "owasp_categories": [
            "A02:2021 - Cryptographic Failures",
            "A04:2021 - Insecure Design",
            "A05:2021 - Security Misconfiguration",
            "A07:2021 - Identification and Authentication Failures",
        ],
    })


@api_bp.route("/reports/download", methods=["GET"])
@login_required
def report_download():
    """Generate and stream a downloadable PDF Incident Report."""
    pdf_bytes = build_incident_report_pdf(generated_by=g.current_user["username"])
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=CookieGuard_Incident_Report.pdf"},
    )


@api_bp.route("/settings", methods=["GET"])
@login_required
def get_settings():
    """Return platform configuration and detection thresholds."""
    return jsonify({"settings": get_all_settings()})


@api_bp.route("/settings", methods=["PUT"])
@login_required
def save_settings():
    """Update configurable thresholds, rate limits, and cookie policies."""
    payload = request.get_json(silent=True) or {}
    allowed_keys = {
        "threshold_low_max",
        "threshold_medium_max",
        "threshold_high_max",
        "auto_block_threshold",
        "max_concurrent_sessions",
        "abnormal_req_per_min",
        "rate_limit_max_attempts",
        "rate_limit_window_seconds",
        "session_lifetime_minutes",
        "cookie_secure_mode",
        "cookie_httponly_mode",
        "cookie_samesite_mode",
    }
    filtered = {k: str(v) for k, v in payload.items() if k in allowed_keys}
    updated = update_settings(filtered)
    return jsonify({"settings": updated, "message": "Settings saved."})
