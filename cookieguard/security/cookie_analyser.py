"""
Cookie Security Analyser
Inspects cookies issued by CookieGuard itself (never external sites and never displays
raw token values). Grades cookie posture from A to F across 6 security attributes and
provides actionable remediation guidance.
"""

from typing import Any, Optional
from flask import current_app, request
from cookieguard.models.rule_model import get_all_settings


def mask_cookie_value(raw_value: str) -> str:
    """Redact raw cookie values so authentication tokens are never exposed."""
    length = len(raw_value or "")
    if length == 0:
        return "[empty]"
    return f"[REDACTED • {length} chars • sha-protected]"


def score_to_grade(score: int) -> str:
    """Convert 0-100 posture score to letter grade A-F."""
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def analyse_cookie_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """
    Evaluate a cookie attribute dictionary across:
    HttpOnly, Secure, SameSite, Expiration, Domain scope, and Path scope.
    Returns score, letter grade (A-F), per-attribute findings, and remediations.
    """
    httponly = bool(policy.get("httponly", True))
    secure = bool(policy.get("secure", False))
    samesite = str(policy.get("samesite") or "None").strip()
    lifetime_minutes = int(policy.get("lifetime_minutes", 60))
    domain = policy.get("domain")  # None means host-only (best practice)
    path = str(policy.get("path") or "/")

    checks = []
    score = 0

    # 1. HttpOnly (20 pts)
    if httponly:
        score += 20
        checks.append({
            "attribute": "HttpOnly",
            "value": "Enabled (True)",
            "status": "pass",
            "points": "20 / 20",
            "explanation": "Prevents client-side JavaScript (document.cookie) from reading the session cookie, mitigating XSS session theft.",
            "remediation": "Keep HttpOnly enabled on all session and authentication cookies.",
        })
    else:
        checks.append({
            "attribute": "HttpOnly",
            "value": "Disabled (False)",
            "status": "fail",
            "points": "0 / 20",
            "explanation": "Client-side scripts can read document.cookie, allowing any XSS vulnerability to exfiltrate session tokens.",
            "remediation": "Set SESSION_COOKIE_HTTPONLY=True immediately.",
        })

    # 2. Secure (20 pts)
    if secure:
        score += 20
        checks.append({
            "attribute": "Secure",
            "value": "Enabled (True)",
            "status": "pass",
            "points": "20 / 20",
            "explanation": "Browsers transmit this cookie exclusively over encrypted HTTPS/TLS connections.",
            "remediation": "Keep Secure=True in all staging and production HTTPS deployments.",
        })
    else:
        score += 5
        checks.append({
            "attribute": "Secure",
            "value": "Disabled (False - Local HTTP Lab)",
            "status": "warn",
            "points": "5 / 20",
            "explanation": "Without the Secure flag, cookies can be transmitted over plaintext HTTP and intercepted by passive network observers. Disabled by default only for local http://127.0.0.1 testing.",
            "remediation": "Enable SESSION_COOKIE_SECURE=1 and serve CookieGuard behind TLS/HTTPS outside localhost.",
        })

    # 3. SameSite (20 pts)
    samesite_norm = samesite.capitalize()
    if samesite_norm == "Strict":
        score += 20
        checks.append({
            "attribute": "SameSite",
            "value": "Strict",
            "status": "pass",
            "points": "20 / 20",
            "explanation": "Browser blocks sending the cookie on all cross-site requests, offering maximum CSRF protection.",
            "remediation": "Maintain SameSite=Strict or SameSite=Lax alongside anti-CSRF tokens.",
        })
    elif samesite_norm == "Lax":
        score += 17
        checks.append({
            "attribute": "SameSite",
            "value": "Lax",
            "status": "pass",
            "points": "17 / 20",
            "explanation": "Blocks cross-site state-changing POST/PUT/DELETE requests while preserving top-level GET navigation.",
            "remediation": "Pair SameSite=Lax with CookieGuard's per-session CSRF tokens, or upgrade to Strict for high-security consoles.",
        })
    else:
        checks.append({
            "attribute": "SameSite",
            "value": samesite or "Unset / None",
            "status": "fail",
            "points": "0 / 20",
            "explanation": "SameSite=None or unset permits cross-origin cookie transmission, increasing CSRF exposure.",
            "remediation": "Set SESSION_COOKIE_SAMESITE='Lax' or 'Strict'.",
        })

    # 4. Expiration / Lifetime (15 pts)
    if 1 <= lifetime_minutes <= 60:
        score += 15
        checks.append({
            "attribute": "Expiration",
            "value": f"{lifetime_minutes} minutes (Bounded)",
            "status": "pass",
            "points": "15 / 15",
            "explanation": "Short session lifetime minimizes the window of exposure if a device is left unattended or a token leaks.",
            "remediation": "Maintain bounded idle/absolute lifetimes and enforce server-side expiration in SQLite.",
        })
    elif 60 < lifetime_minutes <= 480:
        score += 11
        checks.append({
            "attribute": "Expiration",
            "value": f"{lifetime_minutes} minutes (Moderate)",
            "status": "warn",
            "points": "11 / 15",
            "explanation": "Session lifetime exceeds 1 hour; acceptable for shift work but increases exposure if tokens are not rotated.",
            "remediation": "Consider reducing SESSION_LIFETIME_MINUTES to <= 60 minutes and rotating tokens regularly.",
        })
    else:
        score += 3
        checks.append({
            "attribute": "Expiration",
            "value": f"{lifetime_minutes} minutes (Excessive)",
            "status": "fail",
            "points": "3 / 15",
            "explanation": "Long-lived or non-expiring session cookies violate session lifecycle best practices.",
            "remediation": "Limit session lifetime to 15–60 minutes and enforce server-side expiration.",
        })

    # 5. Domain Scope (15 pts)
    if not domain:
        score += 15
        checks.append({
            "attribute": "Domain Scope",
            "value": "Host-Only (Unset)",
            "status": "pass",
            "points": "15 / 15",
            "explanation": "Omitting the Domain attribute locks the cookie strictly to the issuing host (127.0.0.1), preventing sibling subdomain leakage.",
            "remediation": "Keep Domain unset (host-only) unless cross-subdomain SSO is explicitly required.",
        })
    else:
        score += 5
        checks.append({
            "attribute": "Domain Scope",
            "value": f"Wildcard / Explicit ({domain})",
            "status": "warn",
            "points": "5 / 15",
            "explanation": "Setting an explicit Domain shares the cookie across all subdomains, widening the blast radius if any subdomain has XSS.",
            "remediation": "Remove SESSION_COOKIE_DOMAIN so the cookie remains host-only.",
        })

    # 6. Path Scope (10 pts)
    if path == "/":
        score += 10
        checks.append({
            "attribute": "Path Scope",
            "value": "/",
            "status": "pass",
            "points": "10 / 10",
            "explanation": "Cookie path is explicitly scoped to '/' on a dedicated host-only origin.",
            "remediation": "Keep Path explicit; scope to a subpath like '/app' if sharing an origin with untrusted static apps.",
        })
    else:
        score += 8
        checks.append({
            "attribute": "Path Scope",
            "value": path,
            "status": "pass",
            "points": "8 / 10",
            "explanation": "Path attribute restricts cookie transmission to the configured route prefix.",
            "remediation": "Ensure path scoping matches the application's authentication boundary.",
        })

    score = max(0, min(100, score))
    grade = score_to_grade(score)

    recommendations = [c["remediation"] for c in checks if c["status"] != "pass"]
    if not recommendations:
        recommendations.append("All inspected cookie attributes meet enterprise hardening benchmarks.")

    return {
        "cookie_name": policy.get("name", "cookieguard_session"),
        "score": score,
        "grade": grade,
        "checks": checks,
        "recommendations": recommendations,
        "owasp_categories": [
            "OWASP A02:2021 – Cryptographic Failures",
            "OWASP A05:2021 – Security Misconfiguration",
            "OWASP A07:2021 – Identification and Authentication Failures",
        ],
    }


def inspect_own_application_cookies(override: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """
    Inspect cookies issued by CookieGuard itself using live Flask config + DB settings
    and redacted request cookie metadata.
    """
    settings = get_all_settings()
    cfg = current_app.config

    httponly = cfg.get("SESSION_COOKIE_HTTPONLY", True)
    secure = cfg.get("SESSION_COOKIE_SECURE", False)
    samesite = cfg.get("SESSION_COOKIE_SAMESITE", "Lax")
    lifetime_minutes = int(settings.get("session_lifetime_minutes", cfg.get("SESSION_LIFETIME_MINUTES", 60)))
    domain = cfg.get("SESSION_COOKIE_DOMAIN")
    path = cfg.get("SESSION_COOKIE_PATH", "/")

    # Allow DB settings overrides when explicitly configured
    if "cookie_httponly_mode" in settings:
        httponly = settings["cookie_httponly_mode"] == "1"
    if "cookie_secure_mode" in settings:
        secure = settings["cookie_secure_mode"] == "1"
    if "cookie_samesite_mode" in settings:
        samesite = settings["cookie_samesite_mode"]

    policy = {
        "name": cfg.get("SESSION_COOKIE_NAME", "cookieguard_session"),
        "httponly": httponly,
        "secure": secure,
        "samesite": samesite,
        "lifetime_minutes": lifetime_minutes,
        "domain": domain,
        "path": path,
    }
    if override:
        policy.update(override)

    analysis = analyse_cookie_policy(policy)

    # Redacted inventory of cookies observed in the current browser request to CookieGuard
    observed_cookies = []
    for name, val in request.cookies.items():
        observed_cookies.append({
            "name": name,
            "masked_value": mask_cookie_value(val),
            "length": len(val),
            "is_session_cookie": name == policy["name"],
        })

    analysis["observed_cookies"] = observed_cookies
    analysis["policy"] = policy
    return analysis
