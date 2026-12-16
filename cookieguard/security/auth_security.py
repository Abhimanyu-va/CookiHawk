"""
Authentication Security Helpers
Provides CSRF token generation/verification, SQLite-backed authentication rate limiting,
password policy validation, and route protection decorators.
"""

import hmac
import re
import secrets
import time
from functools import wraps
from flask import abort, current_app, g, jsonify, redirect, request, session, url_for
from cookieguard.database import get_db
from cookieguard.models.rule_model import get_all_settings
from cookieguard.models.session_model import get_session_by_token, touch_session
from cookieguard.models.user import get_user_by_id


def get_client_ip() -> str:
    """Return the direct client IP address (localhost-safe)."""
    return request.remote_addr or "127.0.0.1"


def generate_csrf_token() -> str:
    """Return or create a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_request() -> None:
    """
    Validate CSRF token on state-changing requests (POST, PUT, PATCH, DELETE).
    Accepts either X-CSRF-Token header (AJAX/Fetch) or csrf_token form field.
    """
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return

    expected = session.get("_csrf_token")
    provided = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or (request.get_json(silent=True) or {}).get("csrf_token")
    )

    if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
        if request.path.startswith("/api/"):
            abort(403, description="Invalid or missing CSRF token.")
        abort(403, description="CSRF validation failed. Please refresh the page and try again.")


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce strong password hygiene for local analyst accounts."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must include at least one digit."
    return True, ""


def _rate_limit_config() -> tuple[int, int]:
    try:
        settings = get_all_settings()
        max_attempts = int(settings.get("rate_limit_max_attempts", current_app.config["AUTH_RATE_LIMIT_MAX_ATTEMPTS"]))
        window_seconds = int(settings.get("rate_limit_window_seconds", current_app.config["AUTH_RATE_LIMIT_WINDOW_SECONDS"]))
        return max(1, max_attempts), max(10, window_seconds)
    except Exception:
        return (
            current_app.config.get("AUTH_RATE_LIMIT_MAX_ATTEMPTS", 5),
            current_app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 300),
        )


def check_auth_rate_limit(ip_address: str, username: str) -> tuple[bool, int]:
    """
    Check whether login attempts for (ip, username) are rate-limited.
    Returns (is_allowed, retry_after_seconds).
    """
    db = get_db()
    bucket = f"{ip_address}:{username.strip().lower()}"
    now = time.time()
    max_attempts, window_seconds = _rate_limit_config()

    row = db.execute(
        "SELECT attempt_count, window_start, locked_until FROM auth_rate_limits WHERE bucket_key = ?",
        (bucket,),
    ).fetchone()

    if not row:
        return True, 0

    if row["locked_until"] > now:
        return False, int(row["locked_until"] - now) + 1

    if now - row["window_start"] > window_seconds:
        db.execute("DELETE FROM auth_rate_limits WHERE bucket_key = ?", (bucket,))
        db.commit()
        return True, 0

    if row["attempt_count"] >= max_attempts:
        return False, int((row["window_start"] + window_seconds) - now) + 1

    return True, 0


def record_failed_auth_attempt(ip_address: str, username: str) -> tuple[int, bool]:
    """
    Increment failed login attempt counter; returns (attempt_count, newly_locked).
    """
    db = get_db()
    bucket = f"{ip_address}:{username.strip().lower()}"
    now = time.time()
    max_attempts, window_seconds = _rate_limit_config()

    row = db.execute(
        "SELECT attempt_count, window_start FROM auth_rate_limits WHERE bucket_key = ?",
        (bucket,),
    ).fetchone()

    if not row or (now - row["window_start"] > window_seconds):
        count = 1
        locked_until = (now + window_seconds) if count >= max_attempts else 0.0
        db.execute(
            """
            INSERT INTO auth_rate_limits (bucket_key, attempt_count, window_start, locked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(bucket_key) DO UPDATE SET
                attempt_count = excluded.attempt_count,
                window_start = excluded.window_start,
                locked_until = excluded.locked_until
            """,
            (bucket, count, now, locked_until),
        )
        db.commit()
        return count, locked_until > 0

    count = row["attempt_count"] + 1
    locked_until = (now + window_seconds) if count >= max_attempts else 0.0
    db.execute(
        "UPDATE auth_rate_limits SET attempt_count = ?, locked_until = ? WHERE bucket_key = ?",
        (count, locked_until, bucket),
    )
    db.commit()
    return count, locked_until > 0


def clear_auth_rate_limit(ip_address: str, username: str) -> None:
    """Reset rate-limit state after successful authentication."""
    db = get_db()
    bucket = f"{ip_address}:{username.strip().lower()}"
    db.execute("DELETE FROM auth_rate_limits WHERE bucket_key = ?", (bucket,))
    db.commit()


def load_current_session() -> None:
    """
    Before-request hook: validate the Flask session's opaque app_session token against SQLite.
    Ensures revoked, blocked, or expired sessions are immediately invalidated.
    """
    g.current_user = None
    g.current_app_session = None

    user_id = session.get("user_id")
    raw_token = session.get("app_session_token")
    if not user_id or not raw_token:
        return

    app_sess = get_session_by_token(raw_token)
    if not app_sess or app_sess["status"] != "active" or app_sess["user_id"] != user_id:
        # Session was revoked, blocked, or expired server-side: clear client session state
        csrf_keep = session.get("_csrf_token")
        session.clear()
        if csrf_keep:
            session["_csrf_token"] = csrf_keep
        return

    user = get_user_by_id(user_id)
    if not user:
        session.clear()
        return

    touch_session(app_sess["id"])
    g.current_user = user
    g.current_app_session = app_sess


def login_required(view):
    """Protect pages and API endpoints requiring an authenticated active session."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.current_user is None or g.current_app_session is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required", "code": "UNAUTHORIZED"}), 401
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)
    return wrapped
