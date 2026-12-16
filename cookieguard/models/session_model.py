"""
Application Session Model
Tracks real CookieGuard authenticated sessions separately from simulated sessions.
Raw session identifiers are never stored in plaintext or logged; only SHA-256 hashes
and masked references (e.g., cg_app_...a1b2) are persisted.
"""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from cookieguard.database import get_db, utc_now_iso


def hash_session_token(raw_token: str) -> str:
    """Compute SHA-256 digest of an opaque session identifier."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def mask_session_token(raw_token: str, prefix: str = "cg_app_") -> str:
    """Return a non-sensitive masked session reference showing only the last 4 characters."""
    suffix = raw_token[-4:] if len(raw_token) >= 4 else "xxxx"
    return f"{prefix}...{suffix}"


def _parse_iso(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def expire_stale_sessions() -> int:
    """Mark any active sessions past their expires_at timestamp as 'expired'."""
    db = get_db()
    now = utc_now_iso()
    cur = db.execute(
        """
        UPDATE app_sessions
        SET status = 'expired', revoked_reason = COALESCE(revoked_reason, 'Session lifetime expired')
        WHERE status = 'active' AND expires_at <= ?
        """,
        (now,),
    )
    db.commit()
    return cur.rowcount


def create_app_session(
    user_id: int,
    username: str,
    ip_address: str,
    user_agent: str,
    lifetime_minutes: int = 60,
) -> tuple[str, dict]:
    """
    Create a new real application session.
    Returns (raw_token, session_record). Store raw_token ONLY inside Flask's signed
    session cookie; never log or render raw_token in UI/API responses.
    """
    expire_stale_sessions()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)
    masked_ref = mask_session_token(raw_token, "cg_app_")
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_iso = (now_dt + timedelta(minutes=lifetime_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    db = get_db()
    cur = db.execute(
        """
        INSERT INTO app_sessions
        (session_hash, masked_ref, user_id, username, ip_address, user_agent,
         geo_location, status, risk_score, rotation_count, created_at, last_seen_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 0, 0, ?, ?, ?)
        """,
        (
            token_hash,
            masked_ref,
            user_id,
            username,
            ip_address,
            user_agent[:240],
            "Localhost (127.0.0.1)" if ip_address in ("127.0.0.1", "::1") else f"Local Net ({ip_address})",
            now_iso,
            now_iso,
            expires_iso,
        ),
    )
    db.commit()
    row = get_session_by_id(cur.lastrowid)
    return raw_token, row


def get_session_by_id(session_id: int) -> Optional[dict]:
    """Get session metadata by row ID (never returns raw token)."""
    row = get_db().execute(
        """
        SELECT id, masked_ref, user_id, username, ip_address, user_agent, geo_location,
               status, risk_score, rotation_count, created_at, last_seen_at, expires_at, revoked_reason
        FROM app_sessions WHERE id = ?
        """,
        (session_id,),
    ).fetchone()
    return dict(row) if row else None


def get_session_by_token(raw_token: str) -> Optional[dict]:
    """Look up a session by hashing its raw token."""
    if not raw_token:
        return None
    expire_stale_sessions()
    token_hash = hash_session_token(raw_token)
    row = get_db().execute(
        """
        SELECT id, masked_ref, user_id, username, ip_address, user_agent, geo_location,
               status, risk_score, rotation_count, created_at, last_seen_at, expires_at, revoked_reason
        FROM app_sessions WHERE session_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    return dict(row) if row else None


def touch_session(session_id: int, risk_score: Optional[int] = None) -> None:
    """Update last_seen_at timestamp (and optionally risk_score) for an active session."""
    db = get_db()
    if risk_score is not None:
        db.execute(
            "UPDATE app_sessions SET last_seen_at = ?, risk_score = ? WHERE id = ?",
            (utc_now_iso(), max(0, min(100, risk_score)), session_id),
        )
    else:
        db.execute(
            "UPDATE app_sessions SET last_seen_at = ? WHERE id = ?",
            (utc_now_iso(), session_id),
        )
    db.commit()


def rotate_app_session(old_raw_token: str, lifetime_minutes: int = 60) -> Optional[tuple[str, dict]]:
    """
    Cryptographically rotate an active session ID:
    marks old session hash replaced and issues a fresh session_hash + masked_ref.
    Prevents session fixation and limits stolen-token exposure window.
    """
    existing = get_session_by_token(old_raw_token)
    if not existing or existing["status"] != "active":
        return None

    new_raw = secrets.token_urlsafe(32)
    new_hash = hash_session_token(new_raw)
    new_masked = mask_session_token(new_raw, "cg_app_")
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_iso = (now_dt + timedelta(minutes=lifetime_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    db = get_db()
    db.execute(
        """
        UPDATE app_sessions
        SET session_hash = ?, masked_ref = ?, rotation_count = rotation_count + 1,
            last_seen_at = ?, expires_at = ?
        WHERE id = ?
        """,
        (new_hash, new_masked, now_iso, expires_iso, existing["id"]),
    )
    db.commit()
    return new_raw, get_session_by_id(existing["id"])


def revoke_session_by_id(session_id: int, reason: str = "Manually revoked by analyst", new_status: str = "revoked") -> bool:
    """Revoke or block an individual session."""
    db = get_db()
    cur = db.execute(
        """
        UPDATE app_sessions
        SET status = ?, revoked_reason = ?, last_seen_at = ?
        WHERE id = ? AND status = 'active'
        """,
        (new_status, reason, utc_now_iso(), session_id),
    )
    db.commit()
    return cur.rowcount > 0


def revoke_all_user_sessions(user_id: int, reason: str = "Logout from all devices") -> int:
    """Revoke every active session belonging to a user."""
    db = get_db()
    cur = db.execute(
        """
        UPDATE app_sessions
        SET status = 'revoked', revoked_reason = ?, last_seen_at = ?
        WHERE user_id = ? AND status = 'active'
        """,
        (reason, utc_now_iso(), user_id),
    )
    db.commit()
    return cur.rowcount


def list_sessions(user_id: Optional[int] = None, include_inactive: bool = True) -> list[dict]:
    """List application sessions (never exposing session_hash or raw tokens)."""
    expire_stale_sessions()
    query = """
        SELECT id, masked_ref, user_id, username, ip_address, user_agent, geo_location,
               status, risk_score, rotation_count, created_at, last_seen_at, expires_at, revoked_reason
        FROM app_sessions
    """
    params: list = []
    clauses: list[str] = []
    if user_id is not None:
        clauses.append("user_id = ?")
        params.append(user_id)
    if not include_inactive:
        clauses.append("status = 'active'")
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, last_seen_at DESC"
    rows = get_db().execute(query, params).fetchall()
    return [dict(r) for r in rows]


def count_active_sessions_for_user(user_id: int) -> int:
    """Count active real sessions for a given user."""
    expire_stale_sessions()
    return get_db().execute(
        "SELECT COUNT(*) FROM app_sessions WHERE user_id = ? AND status = 'active'",
        (user_id,),
    ).fetchone()[0]
