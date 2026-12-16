"""
Shared Pytest Fixtures for CookieGuard Automated Tests
Uses an isolated temporary SQLite database per test function.
"""

import os
import pytest
from config import TestingConfig
from cookieguard import create_app


@pytest.fixture()
def app(tmp_path):
    """Create a fresh CookieGuard Flask app backed by a temporary SQLite DB."""
    db_file = tmp_path / "test_cookieguard.db"

    class LocalTestConfig(TestingConfig):
        DATABASE_PATH = str(db_file)

    flask_app = create_app(config_object=LocalTestConfig, seed_sample=True)
    yield flask_app


@pytest.fixture()
def client(app):
    """Flask test client."""
    return app.test_client()


def get_csrf_from_html(html: str) -> str:
    """Extract CSRF token from rendered HTML form or meta tag."""
    import re
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    if m:
        return m.group(1)
    raise AssertionError("CSRF token not found in HTML response")


@pytest.fixture()
def auth_client(client):
    """Test client authenticated as the seeded 'analyst' user with CSRF helper."""
    resp = client.get("/login")
    csrf = get_csrf_from_html(resp.get_data(as_text=True))
    login_resp = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "analyst",
            "password": "CookieGuard!2026",
        },
        follow_redirects=False,
    )
    assert login_resp.status_code in (302, 200)
    dash = client.get("/")
    api_csrf = get_csrf_from_html(dash.get_data(as_text=True))
    client.csrf_headers = {"X-CSRF-Token": api_csrf}
    return client
