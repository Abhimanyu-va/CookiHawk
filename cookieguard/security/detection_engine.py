"""
Blue Team – Rule-Based Detection Engine
Evaluates session/authentication telemetry against configurable SQLite detection rules,
calculates 0-100 risk scores with transparent reasons, and classifies severity:
  0–24  : Low
  25–49 : Medium
  50–74 : High
  75–100: Critical
"""

import time
from typing import Any
from cookieguard.models.rule_model import get_all_settings, list_detection_rules


def classify_risk_score(score: int, settings: dict[str, str] | None = None) -> str:
    """Map a 0-100 risk score into Low / Medium / High / Critical tiers."""
    s = settings or {}
    low_max = int(s.get("threshold_low_max", "24"))
    med_max = int(s.get("threshold_medium_max", "49"))
    high_max = int(s.get("threshold_high_max", "74"))

    if score <= low_max:
        return "Low"
    if score <= med_max:
        return "Medium"
    if score <= high_max:
        return "High"
    return "Critical"


def _ip_subnet_changed(baseline_ip: str, current_ip: str) -> bool:
    """Return True if IPv4 /24 prefix or full address differs unexpectedly."""
    if not baseline_ip or not current_ip:
        return False
    if baseline_ip == current_ip:
        return False
    b_parts = baseline_ip.split(".")
    c_parts = current_ip.split(".")
    if len(b_parts) == 4 and len(c_parts) == 4:
        return b_parts[:3] != c_parts[:3]
    return baseline_ip != current_ip


def evaluate_telemetry(telemetry: dict[str, Any], persist_rules_lookup: bool = True) -> dict[str, Any]:
    """
    Evaluate a session telemetry payload against enabled Blue Team detection rules.
    Returns risk_score (0-100), severity, triggered rules, detailed reasons,
    recommended action, and execution time in milliseconds.
    """
    start = time.perf_counter()
    settings = get_all_settings() if persist_rules_lookup else {}
    rules_list = list_detection_rules() if persist_rules_lookup else []
    rules_by_key = {r["rule_key"]: r for r in rules_list}

    max_concurrent = int(settings.get("max_concurrent_sessions", "3"))
    abnormal_rpm = int(settings.get("abnormal_req_per_min", "60"))
    auto_block_threshold = int(settings.get("auto_block_threshold", "75"))

    # Evaluate condition predicates for each supported rule key
    conditions: dict[str, tuple[bool, str]] = {}

    baseline_ip = str(telemetry.get("baseline_ip") or "")
    source_ip = str(telemetry.get("source_ip") or "")
    ip_changed = bool(telemetry.get("ip_changed")) or _ip_subnet_changed(baseline_ip, source_ip)
    conditions["ip_change"] = (
        ip_changed,
        f"Source IP shifted unexpectedly from {baseline_ip or 'baseline'} to {source_ip or 'unknown'}.",
    )

    baseline_ua = str(telemetry.get("baseline_user_agent") or "")
    current_ua = str(telemetry.get("user_agent") or "")
    ua_changed = bool(telemetry.get("user_agent_changed")) or (
        bool(baseline_ua) and bool(current_ua) and baseline_ua != current_ua
    )
    conditions["user_agent_change"] = (
        ua_changed,
        f"Client User-Agent changed from '{baseline_ua[:48]}' to '{current_ua[:48]}'.",
    )

    concurrent_count = int(telemetry.get("concurrent_sessions", 1))
    conditions["concurrent_sessions"] = (
        concurrent_count > max_concurrent,
        f"{concurrent_count} simultaneous sessions detected (configured policy limit: {max_concurrent}).",
    )

    invalid_id = (
        telemetry.get("session_valid") is False
        or telemetry.get("signature_valid") is False
        or bool(telemetry.get("invalid_session_id"))
    )
    conditions["invalid_session_id"] = (
        invalid_id,
        str(telemetry.get("invalid_reason") or "Session identifier failed cryptographic HMAC/store verification."),
    )

    expired = bool(telemetry.get("is_expired"))
    conditions["expired_session"] = (
        expired,
        "Attempted reuse of an expired session identifier past its server-side TTL.",
    )

    rpm = int(telemetry.get("requests_per_min", 5))
    conditions["abnormal_frequency"] = (
        rpm > abnormal_rpm,
        f"Request cadence reached {rpm} req/min (threshold: {abnormal_rpm} req/min).",
    )

    suspicious_auth = (
        bool(telemetry.get("suspicious_auth"))
        or bool(telemetry.get("impossible_travel"))
        or bool(telemetry.get("fixation_detected"))
    )
    auth_detail = telemetry.get("auth_anomaly_detail") or "Suspicious authentication sequence or impossible geolocation shift detected."
    conditions["suspicious_auth_activity"] = (suspicious_auth, str(auth_detail))

    triggered_rules: list[str] = []
    reasons: list[dict[str, Any]] = []
    total_score = 0

    for rule_key, (matched, reason_text) in conditions.items():
        if not matched:
            continue
        rule = rules_by_key.get(rule_key)
        if rule and not rule["enabled"]:
            continue
        weight = int(rule["risk_weight"]) if rule else 30
        rule_name = rule["name"] if rule else rule_key
        total_score += weight
        triggered_rules.append(rule_key)
        reasons.append({
            "rule_key": rule_key,
            "rule_name": rule_name,
            "weight": weight,
            "reason": reason_text,
        })

    risk_score = max(0, min(100, total_score))
    severity = classify_risk_score(risk_score, settings)

    if risk_score >= auto_block_threshold:
        action_taken = "Session Blocked"
    elif risk_score >= 50:
        action_taken = "Flagged & Step-Up Auth Required"
    elif risk_score >= 25:
        action_taken = "Alerted & Monitored"
    else:
        action_taken = "Allowed"

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

    return {
        "detected": len(triggered_rules) > 0,
        "risk_score": risk_score,
        "severity": severity,
        "triggered_rules": triggered_rules,
        "reasons": reasons,
        "summary_reason": " ".join(r["reason"] for r in reasons) if reasons else "Normal session behavior within baseline policy.",
        "action_taken": action_taken,
        "evaluation_ms": elapsed_ms,
    }
