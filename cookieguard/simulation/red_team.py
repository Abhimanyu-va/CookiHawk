"""
Red Team – Synthetic Attack Simulation Engine
Simulates 8 session security attack scenarios using ONLY mock tokens and synthetic
telemetry. Never accesses real browser cookies, credentials, or external targets.
"""

import secrets
from typing import Any
from cookieguard.models.event_model import log_security_event
from cookieguard.models.rule_model import record_simulation_run
from cookieguard.security.detection_engine import evaluate_telemetry


SCENARIOS: list[dict[str, Any]] = [
    {
        "key": "session_hijacking",
        "name": "Session Hijacking Simulation",
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "expected_severity": "Critical",
        "expected_rules": ["ip_change", "user_agent_change", "suspicious_auth_activity"],
        "attack_description": (
            "Simulates an adversary using an intercepted mock session token from a remote "
            "autonomous system and mismatched browser fingerprint."
        ),
        "security_concept": (
            "Bearer session cookies grant access to anyone holding the token unless bound "
            "to contextual telemetry (IP subnet, User-Agent, and step-up checks) and protected via HttpOnly/Secure."
        ),
        "mitigation_recommendations": [
            "Enforce HttpOnly and Secure flags on all session cookies.",
            "Monitor IP subnet and User-Agent fingerprint drift on active sessions.",
            "Trigger automatic session revocation and step-up verification on high-risk context changes.",
        ],
        "telemetry": {
            "username": "sim_alice",
            "baseline_ip": "192.0.2.10",
            "source_ip": "198.51.100.44",
            "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
            "user_agent": "curl/8.4.0 (Synthetic-Attacker-Client)",
            "geo_location": "Frankfurt, DE (Simulated)",
            "concurrent_sessions": 1,
            "requests_per_min": 18,
            "impossible_travel": True,
            "auth_anomaly_detail": "Synthetic session hijacked from remote network with impossible travel transition.",
        },
        "event_type": "SESSION_HIJACK_ATTEMPT",
        "animation_steps": [
            {"stage": "1. Baseline", "detail": "sim_alice signs in from 192.0.2.10 (Chrome)"},
            {"stage": "2. Mock Token Theft", "detail": "Synthetic attacker obtains mock_tok_..."},
            {"stage": "3. Replay Probe", "detail": "Request arrives from 198.51.100.44 (curl/8.4.0)"},
            {"stage": "4. Blue Team", "detail": "IP + UA + Geo anomaly evaluated"},
        ],
    },
    {
        "key": "session_replay",
        "name": "Session Replay Simulation",
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "expected_severity": "High",
        "expected_rules": ["abnormal_frequency", "ip_change"],
        "attack_description": (
            "Simulates high-rate automated replay of a previously captured mock session identifier "
            "to enumerate protected endpoints."
        ),
        "security_concept": (
            "Without request throttling, token rotation, and anomaly detection, captured session "
            "identifiers can be replayed repeatedly at machine speed."
        ),
        "mitigation_recommendations": [
            "Implement per-session sliding-window request throttling.",
            "Rotate session identifiers periodically and after sensitive actions.",
            "Enforce short session lifetimes with explicit server-side revocation.",
        ],
        "telemetry": {
            "username": "sim_replay_user",
            "baseline_ip": "192.0.2.25",
            "source_ip": "203.0.113.19",
            "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0) Firefox/132.0",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0) Firefox/132.0",
            "geo_location": "Tokyo, JP (Simulated)",
            "concurrent_sessions": 1,
            "requests_per_min": 145,
        },
        "event_type": "SESSION_REPLAY_BURST",
        "animation_steps": [
            {"stage": "1. Capture", "detail": "Synthetic HTTP trace captured in isolated lab"},
            {"stage": "2. Replay Burst", "detail": "145 req/min sent using mock token"},
            {"stage": "3. Velocity Check", "detail": "Abnormal request frequency threshold exceeded"},
            {"stage": "4. Mitigation", "detail": "Burst flagged and session throttled/blocked"},
        ],
    },
    {
        "key": "session_fixation",
        "name": "Session Fixation Simulation",
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "expected_severity": "Critical",
        "expected_rules": ["suspicious_auth_activity", "invalid_session_id"],
        "attack_description": (
            "Simulates an attacker pre-seeding a known mock session identifier prior to "
            "authentication and attempting to ride the victim's post-login session."
        ),
        "security_concept": (
            "If an application reuses a pre-authentication session ID after login instead of "
            "rotating it, an attacker who supplied that ID inherits authenticated privileges."
        ),
        "mitigation_recommendations": [
            "Always clear and regenerate session identifiers upon authentication.",
            "Reject externally supplied or pre-seeded session tokens.",
            "Bind CSRF tokens to the newly rotated post-login session.",
        ],
        "telemetry": {
            "username": "sim_victim",
            "baseline_ip": "192.0.2.40",
            "source_ip": "192.0.2.40",
            "baseline_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/17.0",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/17.0",
            "geo_location": "New York, US (Simulated)",
            "fixation_detected": True,
            "invalid_session_id": True,
            "invalid_reason": "Pre-seeded unrotated mock session identifier presented post-authentication.",
            "auth_anomaly_detail": "Session fixation attempt: pre-login token ID persisted across auth boundary.",
            "requests_per_min": 6,
        },
        "event_type": "SESSION_FIXATION_ATTEMPT",
        "animation_steps": [
            {"stage": "1. Pre-Seed", "detail": "Attacker supplies fixed mock token prior to login"},
            {"stage": "2. Auth Boundary", "detail": "Simulated user authenticates"},
            {"stage": "3. Rotation Check", "detail": "Fixation detector spots unrotated token"},
            {"stage": "4. Defense", "detail": "Token invalidated & fresh ID enforced"},
        ],
    },
    {
        "key": "cookie_tampering",
        "name": "Cookie Tampering Simulation",
        "owasp_category": "A02:2021 Cryptographic Failures",
        "expected_severity": "High",
        "expected_rules": ["invalid_session_id"],
        "attack_description": (
            "Simulates modifying a mock signed cookie's role claim ('analyst' -> 'admin') "
            "without possessing the server's HMAC signing secret."
        ),
        "security_concept": (
            "Client-stored cookie payloads must never be trusted unless verified with a strong "
            "HMAC signature or backed by opaque server-side session storage."
        ),
        "mitigation_recommendations": [
            "Use opaque server-side tokens or HMAC-SHA256 signed cookies (e.g. Flask/itsdangerous).",
            "Never store mutable authorization roles in unsigned cookies.",
            "Log and alert on every signature verification failure.",
        ],
        "telemetry": {
            "username": "sim_tamper",
            "baseline_ip": "192.0.2.55",
            "source_ip": "192.0.2.55",
            "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
            "geo_location": "Local Lab Subnet (Simulated)",
            "signature_valid": False,
            "invalid_reason": "Mock cookie HMAC-SHA256 digest mismatch after simulated role claim alteration.",
            "requests_per_min": 4,
        },
        "event_type": "COOKIE_TAMPER_ATTEMPT",
        "animation_steps": [
            {"stage": "1. Decode Mock", "detail": "Synthetic cookie payload role='analyst'"},
            {"stage": "2. Bit-Flip", "detail": "Payload altered to role='superadmin'"},
            {"stage": "3. HMAC Verify", "detail": "Server cryptographic signature verification fails"},
            {"stage": "4. Reject", "detail": "Tampered cookie rejected & SOC alert raised"},
        ],
    },
    {
        "key": "expired_session",
        "name": "Expired Session Simulation",
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "expected_severity": "Medium",
        "expected_rules": ["expired_session"],
        "attack_description": (
            "Simulates re-submitting a mock session token whose server-side expiration timestamp "
            "has already elapsed."
        ),
        "security_concept": (
            "Relying only on browser cookie Max-Age is insufficient because attackers can retain "
            "and replay old tokens indefinitely unless the server enforces TTL."
        ),
        "mitigation_recommendations": [
            "Enforce server-side absolute and idle expiration timestamps in SQLite/session store.",
            "Automatically purge or mark expired sessions inactive before authorization.",
            "Set bounded cookie expiration aligned with server TTL.",
        ],
        "telemetry": {
            "username": "sim_expired_user",
            "baseline_ip": "192.0.2.61",
            "source_ip": "192.0.2.61",
            "baseline_user_agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0",
            "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0",
            "geo_location": "Toronto, CA (Simulated)",
            "is_expired": True,
            "requests_per_min": 3,
        },
        "event_type": "EXPIRED_SESSION_REUSE",
        "animation_steps": [
            {"stage": "1. Stale Token", "detail": "Mock token created 180 mins ago (TTL 60m)"},
            {"stage": "2. Resubmission", "detail": "Client bypasses browser expiry and sends token"},
            {"stage": "3. Server TTL", "detail": "Server expiration check flags stale session"},
            {"stage": "4. Re-Auth", "detail": "Access denied; user prompted to re-authenticate"},
        ],
    },
    {
        "key": "concurrent_abuse",
        "name": "Concurrent Session Abuse",
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "expected_severity": "High",
        "expected_rules": ["concurrent_sessions", "user_agent_change"],
        "attack_description": (
            "Simulates 6 simultaneous active mock sessions under one account across disparate "
            "devices, indicating credential sharing or token distribution."
        ),
        "security_concept": (
            "Unbounded concurrent sessions allow compromised credentials or shared tokens to "
            "persist unnoticed alongside legitimate user activity."
        ),
        "mitigation_recommendations": [
            "Configure a strict maximum concurrent session limit per user account.",
            "Auto-revoke oldest sessions or alert the user upon new device sign-in.",
            "Provide a 'Logout from all devices' control in session management.",
        ],
        "telemetry": {
            "username": "sim_shared_acct",
            "baseline_ip": "192.0.2.72",
            "source_ip": "192.0.2.72",
            "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0) Edge/131.0",
            "user_agent": "Mozilla/5.0 (Linux; Android 14) Mobile Safari/537.36",
            "geo_location": "London, UK (Simulated)",
            "concurrent_sessions": 6,
            "requests_per_min": 22,
        },
        "event_type": "CONCURRENT_SESSION_ABUSE",
        "animation_steps": [
            {"stage": "1. Baseline", "detail": "User holds 3 normal active sessions (limit: 3)"},
            {"stage": "2. Fan-Out", "detail": "Sessions #4, #5, #6 spawn on new devices"},
            {"stage": "3. Threshold", "detail": "Concurrency rule detects 6 > 3 active sessions"},
            {"stage": "4. Enforce", "detail": "Abuse flagged & excess sessions targeted"},
        ],
    },
    {
        "key": "suspicious_device",
        "name": "Suspicious Device Change",
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "expected_severity": "Medium",
        "expected_rules": ["user_agent_change"],
        "attack_description": (
            "Simulates a live mock session abruptly switching from a desktop browser User-Agent "
            "to an automated headless scripting client."
        ),
        "security_concept": (
            "A legitimate session rarely morphs its OS and browser engine mid-session; sudden "
            "User-Agent drift is a strong indicator of token extraction or automated abuse."
        ),
        "mitigation_recommendations": [
            "Record baseline User-Agent fingerprint at session creation.",
            "Trigger anomaly scoring and step-up MFA on major OS/browser changes.",
            "Inspect automated user agents attempting authenticated API calls.",
        ],
        "telemetry": {
            "username": "sim_device_user",
            "baseline_ip": "192.0.2.90",
            "source_ip": "192.0.2.90",
            "baseline_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
            "user_agent": "Python-Requests/2.32.0 (Headless-Automation)",
            "geo_location": "Austin, US (Simulated)",
            "concurrent_sessions": 1,
            "requests_per_min": 12,
        },
        "event_type": "SUSPICIOUS_DEVICE_CHANGE",
        "animation_steps": [
            {"stage": "1. Fingerprint", "detail": "Session bound to Windows Chrome/131.0"},
            {"stage": "2. Switch", "detail": "Same mock token arrives from Python-Requests"},
            {"stage": "3. Drift Check", "detail": "User-Agent fingerprint mismatch flagged"},
            {"stage": "4. Alert", "detail": "Medium/High alert emitted to SOC queue"},
        ],
    },
    {
        "key": "abnormal_geolocation",
        "name": "Abnormal Geolocation Change",
        "owasp_category": "A07:2021 Identification and Authentication Failures",
        "expected_severity": "Critical",
        "expected_rules": ["ip_change", "suspicious_auth_activity"],
        "attack_description": (
            "Simulates an impossible-travel event where a mock session active in New York "
            "reappears 4 minutes later from a distant autonomous system in Singapore."
        ),
        "security_concept": (
            "Physical travel speed constraints make cross-continental IP hops within minutes "
            "statistically indicative of credential compromise or VPN/proxy session sharing."
        ),
        "mitigation_recommendations": [
            "Correlate IP subnet transitions with geolocation velocity checks.",
            "Block or challenge impossible-travel sessions immediately.",
            "Invalidate active tokens and notify the account owner.",
        ],
        "telemetry": {
            "username": "sim_traveler",
            "baseline_ip": "192.0.2.15",
            "source_ip": "203.0.113.210",
            "baseline_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0",
            "geo_location": "New York, US -> Singapore, SG (4 mins, Simulated)",
            "impossible_travel": True,
            "auth_anomaly_detail": "Impossible travel velocity (>15,000 km in 4 minutes) detected on mock session.",
            "requests_per_min": 9,
        },
        "event_type": "ABNORMAL_GEOLOCATION_SHIFT",
        "animation_steps": [
            {"stage": "1. Origin", "detail": "Session active in New York (192.0.2.15)"},
            {"stage": "2. Hop (4m)", "detail": "Same mock token observed in Singapore (203.0.113.210)"},
            {"stage": "3. Velocity", "detail": "Impossible travel + IP subnet shift triggered"},
            {"stage": "4. Containment", "detail": "Critical alert raised & session blocked"},
        ],
    },
]


SCENARIO_MAP: dict[str, dict[str, Any]] = {s["key"]: s for s in SCENARIOS}


def list_scenarios() -> list[dict[str, Any]]:
    """Return all 8 Red Team simulation scenarios with metadata."""
    return [
        {
            "key": s["key"],
            "name": s["name"],
            "owasp_category": s["owasp_category"],
            "expected_severity": s["expected_severity"],
            "expected_rules": s["expected_rules"],
            "attack_description": s["attack_description"],
            "security_concept": s["security_concept"],
            "mitigation_recommendations": s["mitigation_recommendations"],
            "animation_steps": s["animation_steps"],
        }
        for s in SCENARIOS
    ]


def run_simulation_scenario(scenario_key: str, persist: bool = True) -> dict[str, Any]:
    """
    Execute a synthetic attack scenario using an ephemeral mock token,
    pass its telemetry through the live Blue Team detection engine,
    and optionally persist the SIMULATED security event + simulation run.
    """
    scenario = SCENARIO_MAP.get(scenario_key)
    if not scenario:
        raise ValueError(f"Unknown simulation scenario: {scenario_key}")

    # Generate an isolated mock token reference (never a real session token)
    mock_suffix = secrets.token_hex(2)
    masked_mock_ref = f"mock_tok_...{mock_suffix}"

    telemetry = dict(scenario["telemetry"])
    evaluation = evaluate_telemetry(telemetry, persist_rules_lookup=True)

    expected_detection = True
    actual_detection = evaluation["detected"]
    expected_rules = set(scenario["expected_rules"])
    actual_rules = set(evaluation["triggered_rules"])

    created_event = None
    run_record = None
    if persist:
        created_event = log_security_event(
            event_source="SIMULATED",
            username=telemetry["username"],
            masked_session_ref=masked_mock_ref,
            source_ip=telemetry["source_ip"],
            user_agent=telemetry["user_agent"],
            geo_location=telemetry["geo_location"],
            event_type=scenario["event_type"],
            severity=evaluation["severity"],
            risk_score=evaluation["risk_score"],
            detection_reason=evaluation["summary_reason"],
            triggered_rules=evaluation["triggered_rules"],
            action_taken=evaluation["action_taken"],
            scenario_key=scenario["key"],
            is_normal_baseline=0,
            create_alert=actual_detection,
            alert_title=f"[SIMULATED] {scenario['name']}",
        )
        run_record = record_simulation_run(
            scenario_key=scenario["key"],
            scenario_name=scenario["name"],
            expected_detection=expected_detection,
            actual_detection=actual_detection,
            risk_score=evaluation["risk_score"],
            severity=evaluation["severity"],
            response_time_ms=evaluation["evaluation_ms"],
            triggered_rules=evaluation["triggered_rules"],
            summary=evaluation["summary_reason"],
        )

    return {
        "scenario": {
            "key": scenario["key"],
            "name": scenario["name"],
            "owasp_category": scenario["owasp_category"],
            "attack_description": scenario["attack_description"],
            "security_concept": scenario["security_concept"],
            "mitigation_recommendations": scenario["mitigation_recommendations"],
            "animation_steps": scenario["animation_steps"],
        },
        "masked_mock_token": masked_mock_ref,
        "expected": {
            "detected": expected_detection,
            "severity": scenario["expected_severity"],
            "rules": sorted(expected_rules),
        },
        "actual": {
            "detected": actual_detection,
            "risk_score": evaluation["risk_score"],
            "severity": evaluation["severity"],
            "rules": sorted(actual_rules),
            "reasons": evaluation["reasons"],
            "action_taken": evaluation["action_taken"],
            "response_time_ms": evaluation["evaluation_ms"],
        },
        "detection_matched": actual_detection == expected_detection,
        "generated_event": created_event,
        "simulation_run": run_record,
    }
