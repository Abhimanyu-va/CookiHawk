"""
Authentication & Session Lifecycle Blueprint
Handles registration, login, logout, logout-all-devices, rate limiting, and session rotation.
"""

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from cookieguard.models.event_model import log_security_event
from cookieguard.models.rule_model import get_all_settings
from cookieguard.models.session_model import (
    count_active_sessions_for_user,
    create_app_session,
    revoke_all_user_sessions,
    revoke_session_by_id,
)
from cookieguard.models.user import (
    create_user,
    get_user_by_email,
    get_user_by_username,
    verify_user_credentials,
)
from cookieguard.security.auth_security import (
    check_auth_rate_limit,
    clear_auth_rate_limit,
    generate_csrf_token,
    get_client_ip,
    login_required,
    record_failed_auth_attempt,
    validate_password_strength,
)

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate analyst account with rate limiting and session fixation protection."""
    if g.current_user is not None:
        return redirect(url_for("pages.overview"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip_addr = get_client_ip()
        ua = request.headers.get("User-Agent", "Unknown")

        if not username or not password:
            flash("Username and password are required.", "danger")
            return render_template("auth/login.html"), 400

        allowed, retry_after = check_auth_rate_limit(ip_addr, username)
        if not allowed:
            log_security_event(
                event_source="APPLICATION",
                username=username,
                masked_session_ref="unauthenticated",
                source_ip=ip_addr,
                user_agent=ua,
                event_type="AUTH_RATE_LIMITED",
                severity="High",
                risk_score=65,
                detection_reason=f"Login blocked by rate limiter after repeated failures (retry in {retry_after}s).",
                triggered_rules=["suspicious_auth_activity"],
                action_taken="Login Throttled (429)",
                alert_title="Authentication Rate Limit Triggered",
            )
            flash(f"Too many failed login attempts. Try again in {retry_after} seconds.", "danger")
            return render_template("auth/login.html"), 429

        user = verify_user_credentials(username, password)
        if not user:
            attempts, locked = record_failed_auth_attempt(ip_addr, username)
            sev = "High" if locked else ("Medium" if attempts >= 3 else "Low")
            score = 60 if locked else min(45, attempts * 12)
            log_security_event(
                event_source="APPLICATION",
                username=username,
                masked_session_ref="unauthenticated",
                source_ip=ip_addr,
                user_agent=ua,
                event_type="AUTH_LOGIN_FAILED",
                severity=sev,
                risk_score=score,
                detection_reason=f"Invalid credentials provided (attempt #{attempts}).",
                triggered_rules=["suspicious_auth_activity"] if attempts >= 3 else [],
                action_taken="Rejected" + (" & Rate-Limited" if locked else ""),
                create_alert=attempts >= 3,
            )
            flash("Invalid username or password.", "danger")
            return render_template("auth/login.html"), 401

        # Successful authentication
        clear_auth_rate_limit(ip_addr, username)
        settings = get_all_settings()
        lifetime_min = int(settings.get("session_lifetime_minutes", "60"))
        max_concurrent = int(settings.get("max_concurrent_sessions", "3"))

        # Check concurrent session policy before creating the new session
        existing_active = count_active_sessions_for_user(user["id"])

        # Mitigate session fixation: clear any pre-existing session state and issue a fresh token
        session.clear()
        generate_csrf_token()
        raw_token, app_sess = create_app_session(
            user_id=user["id"],
            username=user["username"],
            ip_address=ip_addr,
            user_agent=ua,
            lifetime_minutes=lifetime_min,
        )
        session["user_id"] = user["id"]
        session["app_session_token"] = raw_token
        session.permanent = True

        if existing_active + 1 > max_concurrent:
            log_security_event(
                event_source="APPLICATION",
                username=user["username"],
                masked_session_ref=app_sess["masked_ref"],
                source_ip=ip_addr,
                user_agent=ua,
                event_type="CONCURRENT_SESSION_EXCEEDED",
                severity="Medium",
                risk_score=35,
                detection_reason=f"User now holds {existing_active + 1} concurrent active sessions (policy limit: {max_concurrent}).",
                triggered_rules=["concurrent_sessions"],
                action_taken="Allowed with Alert",
            )
        else:
            log_security_event(
                event_source="APPLICATION",
                username=user["username"],
                masked_session_ref=app_sess["masked_ref"],
                source_ip=ip_addr,
                user_agent=ua,
                event_type="USER_LOGIN_SUCCESS",
                severity="Low",
                risk_score=0,
                detection_reason="Analyst authenticated cleanly; fresh session identifier issued.",
                triggered_rules=[],
                action_taken="Allowed",
                is_normal_baseline=1,
                create_alert=False,
            )

        next_url = request.args.get("next") or ""
        if not next_url.startswith("/") or next_url.startswith("//"):
            next_url = url_for("pages.overview")
        return redirect(next_url)

    return render_template("auth/login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new local CookieGuard analyst account."""
    if g.current_user is not None:
        return redirect(url_for("pages.overview"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        if not username or len(username) < 3 or len(username) > 32:
            flash("Username must be between 3 and 32 characters.", "danger")
            return render_template("auth/register.html"), 400

        if "@" not in email or "." not in email:
            flash("Please provide a valid email address.", "danger")
            return render_template("auth/register.html"), 400

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("auth/register.html"), 400

        ok, msg = validate_password_strength(password)
        if not ok:
            flash(msg, "danger")
            return render_template("auth/register.html"), 400

        if get_user_by_username(username):
            flash("That username is already registered.", "danger")
            return render_template("auth/register.html"), 409

        if get_user_by_email(email):
            flash("That email address is already registered.", "danger")
            return render_template("auth/register.html"), 409

        user = create_user(username=username, email=email, password=password, role="analyst")
        log_security_event(
            event_source="APPLICATION",
            username=user["username"],
            masked_session_ref="registration",
            source_ip=get_client_ip(),
            user_agent=request.headers.get("User-Agent", "Unknown"),
            event_type="USER_REGISTERED",
            severity="Low",
            risk_score=0,
            detection_reason="New local analyst account created with salted password hash.",
            triggered_rules=[],
            action_taken="Account Created",
            is_normal_baseline=1,
            create_alert=False,
        )
        flash("Account created successfully. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Revoke current session and clear cookie."""
    sess = g.current_app_session
    user = g.current_user
    if sess:
        revoke_session_by_id(sess["id"], reason="User signed out")
        log_security_event(
            event_source="APPLICATION",
            username=user["username"],
            masked_session_ref=sess["masked_ref"],
            source_ip=get_client_ip(),
            user_agent=request.headers.get("User-Agent", "Unknown"),
            event_type="USER_LOGOUT",
            severity="Low",
            risk_score=0,
            detection_reason="User initiated normal logout; server session revoked.",
            triggered_rules=[],
            action_taken="Session Revoked",
            is_normal_baseline=1,
            create_alert=False,
        )
    session.clear()
    generate_csrf_token()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/logout-all", methods=["POST"])
@login_required
def logout_all():
    """Revoke all active sessions across every device for the current user."""
    user = g.current_user
    sess = g.current_app_session
    count = revoke_all_user_sessions(user["id"], reason="Logout from all devices")
    log_security_event(
        event_source="APPLICATION",
        username=user["username"],
        masked_session_ref=sess["masked_ref"] if sess else "unknown",
        source_ip=get_client_ip(),
        user_agent=request.headers.get("User-Agent", "Unknown"),
        event_type="LOGOUT_ALL_DEVICES",
        severity="Low",
        risk_score=10,
        detection_reason=f"User revoked all active sessions ({count} session(s) terminated).",
        triggered_rules=[],
        action_taken="All Sessions Revoked",
        create_alert=False,
    )
    session.clear()
    generate_csrf_token()
    flash(f"Signed out from all devices ({count} session(s) revoked).", "info")
    return redirect(url_for("auth.login"))
