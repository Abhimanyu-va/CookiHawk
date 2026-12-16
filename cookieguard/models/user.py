"""
User Account Model
Handles user registration, credential verification with Werkzeug password hashing,
and user lookup via parameterized SQLite queries.
"""

from typing import Optional
from werkzeug.security import check_password_hash, generate_password_hash
from cookieguard.database import get_db, utc_now_iso


def get_user_by_id(user_id: int) -> Optional[dict]:
    """Fetch a user record (excluding password_hash) by primary key."""
    row = get_db().execute(
        "SELECT id, username, email, role, created_at, last_login_at FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return dict(row) if row else None


def get_user_by_username(username: str) -> Optional[dict]:
    """Fetch a full user record by username (case-sensitive normalized strip)."""
    row = get_db().execute(
        "SELECT id, username, email, password_hash, role, created_at, last_login_at FROM users WHERE username = ?",
        (username.strip(),),
    ).fetchone()
    return dict(row) if row else None


def get_user_by_email(email: str) -> Optional[dict]:
    """Fetch a user record by email address."""
    row = get_db().execute(
        "SELECT id, username, email, role, created_at, last_login_at FROM users WHERE LOWER(email) = LOWER(?)",
        (email.strip(),),
    ).fetchone()
    return dict(row) if row else None


def create_user(username: str, email: str, password: str, role: str = "analyst") -> dict:
    """Create a new user with salted scrypt/PBKDF2 password hashing."""
    db = get_db()
    now = utc_now_iso()
    pw_hash = generate_password_hash(password)
    cursor = db.execute(
        """
        INSERT INTO users (username, email, password_hash, role, created_at, last_login_at)
        VALUES (?, ?, ?, ?, ?, NULL)
        """,
        (username.strip(), email.strip().lower(), pw_hash, role, now),
    )
    db.commit()
    return get_user_by_id(cursor.lastrowid)


def verify_user_credentials(username: str, password: str) -> Optional[dict]:
    """Verify username and password hash; update last_login_at on success."""
    user = get_user_by_username(username)
    if not user:
        return None
    if not check_password_hash(user["password_hash"], password):
        return None

    db = get_db()
    db.execute(
        "UPDATE users SET last_login_at = ? WHERE id = ?",
        (utc_now_iso(), user["id"]),
    )
    db.commit()
    return get_user_by_id(user["id"])
