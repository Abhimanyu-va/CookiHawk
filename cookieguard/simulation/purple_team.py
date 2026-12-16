"""
Purple Team – Security Validation Engine
Evaluates detection coverage, missed detections, false positive rate (using labelled
normal baseline events), response latency, and before/after remediation comparisons.
"""

from typing import Any
from cookieguard.database import get_db
from cookieguard.models.rule_model import list_detection_rules
from cookieguard.security.cookie_analyser import analyse_cookie_policy, inspect_own_application_cookies
from cookieguard.security.detection_engine import evaluate_telemetry
from cookieguard.simulation.red_team import SCENARIOS


# Labelled normal baseline events used to benchmark False Positive Rate (FPR)
LABELLED_NORMAL_EVENTS: list[dict[str, Any]] = [
    {
        "label": "Normal Office Browser Refresh",
        "username": "normal_alice",
        "baseline_ip": "192.0.2.10",
        "source_ip": "192.0.2.10",
        "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
        "concurrent_sessions": 1,
        "requests_per_min": 8,
    },
    {
        "label": "Normal Same-Subnet DHCP Renewal",
        "username": "normal_bob",
        "baseline_ip": "192.0.2.14",
        "source_ip": "192.0.2.19",
        "baseline_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/17.0",
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/17.0",
        "concurrent_sessions": 2,
        "requests_per_min": 12,
    },
    {
        "label": "Normal Multi-Tab Dashboard Polling",
        "username": "normal_carol",
        "baseline_ip": "192.0.2.50",
        "source_ip": "192.0.2.50",
        "baseline_user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0",
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0",
        "concurrent_sessions": 2,
        "requests_per_min": 24,
    },
    {
        "label": "Normal Mobile + Desktop Dual Session",
        "username": "normal_dan",
        "baseline_ip": "192.0.2.88",
        "source_ip": "192.0.2.88",
        "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0) Edge/131.0",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0) Edge/131.0",
        "concurrent_sessions": 2,
        "requests_per_min": 6,
    },
    {
        "label": "Normal API Telemetry Fetch",
        "username": "normal_eve",
        "baseline_ip": "192.0.2.99",
        "source_ip": "192.0.2.99",
        "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
        "concurrent_sessions": 1,
        "requests_per_min": 15,
    },
]


def run_purple_team_validation() -> dict[str, Any]:
    """
    Execute a deterministic validation pass over all 8 Red Team scenarios and
    5 labelled normal baseline events using the current live Blue Team rules,
    plus compute before/after remediation metrics.
    """
    scenario_results = []
    detected_count = 0
    missed_count = 0
    latencies: list[float] = []

    for sc in SCENARIOS:
        ev = evaluate_telemetry(dict(sc["telemetry"]), persist_rules_lookup=True)
        detected = ev["detected"]
        if detected:
            detected_count += 1
        else:
            missed_count += 1
        latencies.append(ev["evaluation_ms"])
        scenario_results.append({
            "key": sc["key"],
            "name": sc["name"],
            "expected_severity": sc["expected_severity"],
            "actual_severity": ev["severity"],
            "risk_score": ev["risk_score"],
            "detected": detected,
            "triggered_rules": ev["triggered_rules"],
            "expected_rules": sc["expected_rules"],
            "response_time_ms": ev["evaluation_ms"],
            "action_taken": ev["action_taken"],
        })

    total_scenarios = len(SCENARIOS)
    coverage_pct = round((detected_count / total_scenarios) * 100.0, 1) if total_scenarios else 0.0
    avg_response_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

    # Evaluate labelled normal events (benchmark + DB baseline events) for False Positive Rate
    false_positives = 0
    normal_results = []
    for ne in LABELLED_NORMAL_EVENTS:
        ev = evaluate_telemetry(dict(ne), persist_rules_lookup=True)
        is_fp = ev["detected"] and ev["risk_score"] >= 25
        if is_fp:
            false_positives += 1
        normal_results.append({
            "label": ne["label"],
            "risk_score": ev["risk_score"],
            "severity": ev["severity"],
            "false_positive": is_fp,
        })

    # Include labelled normal baseline events persisted in SQLite
    db_normals = get_db().execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN risk_score >= 25 THEN 1 ELSE 0 END) AS fps FROM security_events WHERE is_normal_baseline = 1"
    ).fetchone()
    db_normal_total = db_normals["total"] or 0
    db_normal_fps = db_normals["fps"] or 0

    total_normal_checked = len(LABELLED_NORMAL_EVENTS) + db_normal_total
    total_fps = false_positives + db_normal_fps
    fpr_pct = round((total_fps / total_normal_checked) * 100.0, 2) if total_normal_checked else 0.0

    # Before vs After Remediation comparison
    rules = list_detection_rules()
    enabled_rules = sum(1 for r in rules if r["enabled"])
    total_rules = len(rules)
    cookie_live = inspect_own_application_cookies()
    cookie_before = analyse_cookie_policy({
        "name": "cookieguard_session",
        "httponly": False,
        "secure": False,
        "samesite": "None",
        "lifetime_minutes": 1440,
        "domain": ".cookieguard.local",
        "path": "/",
    })
    cookie_hardened = analyse_cookie_policy({
        "name": "cookieguard_session",
        "httponly": True,
        "secure": True,
        "samesite": "Strict",
        "lifetime_minutes": 30,
        "domain": None,
        "path": "/",
    })

    before_after = {
        "before_remediation": {
            "label": "Unhardened Baseline (No Rules / Weak Cookies)",
            "detection_coverage_pct": 0.0,
            "cookie_score": cookie_before["score"],
            "cookie_grade": cookie_before["grade"],
            "session_rotation": "Disabled",
            "csrf_protection": "Disabled",
        },
        "current_posture": {
            "label": "Current Active Configuration",
            "detection_coverage_pct": coverage_pct,
            "cookie_score": cookie_live["score"],
            "cookie_grade": cookie_live["grade"],
            "enabled_rules": f"{enabled_rules}/{total_rules}",
            "session_rotation": "Enabled",
            "csrf_protection": "Enabled",
        },
        "after_remediation": {
            "label": "Full Enterprise Hardening Target",
            "detection_coverage_pct": 100.0,
            "cookie_score": cookie_hardened["score"],
            "cookie_grade": cookie_hardened["grade"],
            "session_rotation": "Enabled + Auto-Expire",
            "csrf_protection": "Strict + SameSite=Strict",
        },
    }

    return {
        "total_scenarios": total_scenarios,
        "detected_scenarios": detected_count,
        "missed_scenarios": missed_count,
        "detection_coverage_pct": coverage_pct,
        "false_positive_rate_pct": fpr_pct,
        "normal_events_evaluated": total_normal_checked,
        "false_positives_count": total_fps,
        "avg_response_time_ms": avg_response_ms,
        "scenario_results": scenario_results,
        "normal_results": normal_results,
        "rules": rules,
        "before_after": before_after,
    }
