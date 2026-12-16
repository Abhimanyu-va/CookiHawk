"""
CookieGuard Configuration Module
Centralizes application, session cookie, rate-limiting, and detection defaults.
"""

import os
import secrets
from datetime import timedelta
from dotenv import load_dotenv

# Load environment variables from .env if present
load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _env_bool(name: str, default: bool = False) -> bool:
    """Parse boolean environment variables safely."""
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class Config:
    """Base configuration for CookieGuard (local isolated training environment)."""

    APP_NAME = "CookieGuard"
    APP_AUTHOR = "Abhimannyu V A"
    APP_VERSION = "1.0.0"

    # Cryptographic secret key (auto-generates ephemeral key if unset in dev)
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    # SQLite database path
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        os.path.join(BASE_DIR, "instance", "cookieguard.db"),
    )

    # Localhost binding by default so simulations never expose external endpoints
    HOST = os.environ.get("FLASK_HOST", "127.0.0.1")
    PORT = int(os.environ.get("FLASK_PORT", "5000"))
    DEBUG = _env_bool("FLASK_DEBUG", False)

    # Cookie security settings for the platform's own Flask session cookie
    # Note: In local HTTP (127.0.0.1), SESSION_COOKIE_SECURE defaults to False so browsers
    # send cookies over http://127.0.0.1, while Cookie Analyser flags this clearly and
    # demonstrates the HTTPS remediation.
    SESSION_COOKIE_NAME = "cookieguard_session"
    SESSION_COOKIE_HTTPONLY = _env_bool("SESSION_COOKIE_HTTPONLY", True)
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    SESSION_COOKIE_SAMESITE = os.environ.get("SESSION_COOKIE_SAMESITE", "Lax")
    SESSION_COOKIE_PATH = "/"
    SESSION_LIFETIME_MINUTES = int(os.environ.get("SESSION_LIFETIME_MINUTES", "60"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_LIFETIME_MINUTES)

    # Authentication rate limiting (per IP + username bucket)
    AUTH_RATE_LIMIT_MAX_ATTEMPTS = int(os.environ.get("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "5"))
    AUTH_RATE_LIMIT_WINDOW_SECONDS = int(os.environ.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", "300"))

    # Default maximum concurrent active sessions per user before flagging/enforcing
    MAX_CONCURRENT_SESSIONS = int(os.environ.get("MAX_CONCURRENT_SESSIONS", "3"))


class TestingConfig(Config):
    """Isolated configuration used by automated pytest suite."""

    TESTING = True
    SECRET_KEY = "test-secret-key-cookieguard-isolated"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = False
    SESSION_COOKIE_SAMESITE = "Lax"
    AUTH_RATE_LIMIT_MAX_ATTEMPTS = 5
    AUTH_RATE_LIMIT_WINDOW_SECONDS = 300
