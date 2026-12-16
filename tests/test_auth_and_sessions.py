"""
Phase 1 & 2 Tests: Authentication, CSRF, Rate Limiting, Dashboard & Session Management
"""

from tests.conftest import get_csrf_from_html


def test_health_endpoint(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_unauthenticated_redirect(client):
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    api_resp = client.get("/api/dashboard/metrics")
    assert api_resp.status_code == 401


def test_register_and_login_flow(client):
    reg_page = client.get("/register")
    csrf = get_csrf_from_html(reg_page.get_data(as_text=True))

    resp = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "username": "newanalyst",
            "email": "newanalyst@cookieguard.local",
            "password": "StrongPass!99",
            "confirm_password": "StrongPass!99",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    login_page = client.get("/login")
    csrf2 = get_csrf_from_html(login_page.get_data(as_text=True))
    login_resp = client.post(
        "/login",
        data={
            "csrf_token": csrf2,
            "username": "newanalyst",
            "password": "StrongPass!99",
        },
        follow_redirects=True,
    )
    assert login_resp.status_code == 200
    assert b"Security Operations Overview" in login_resp.data


def test_csrf_blocks_forged_post(client):
    resp = client.post(
        "/login",
        data={"username": "analyst", "password": "CookieGuard!2026"},
    )
    assert resp.status_code == 403


def test_auth_rate_limiting(client):
    login_page = client.get("/login")
    csrf = get_csrf_from_html(login_page.get_data(as_text=True))

    for _ in range(5):
        r = client.post(
            "/login",
            data={"csrf_token": csrf, "username": "analyst", "password": "WrongPassword1"},
        )
        assert r.status_code == 401

    # 6th attempt should be rate-limited (429)
    blocked = client.post(
        "/login",
        data={"csrf_token": csrf, "username": "analyst", "password": "WrongPassword1"},
    )
    assert blocked.status_code == 429


def test_dashboard_metrics_authenticated(auth_client):
    resp = auth_client.get("/api/dashboard/metrics")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["active_sessions"] >= 1
    assert "overall_security_score" in data
    assert "recent_events" in data


def test_session_rotation_and_revocation(auth_client):
    # List current sessions
    sess_resp = auth_client.get("/api/sessions")
    assert sess_resp.status_code == 200
    sessions = sess_resp.get_json()["sessions"]
    current = next(s for s in sessions if s["is_current"])
    old_ref = current["masked_ref"]

    # Rotate current session
    rot_resp = auth_client.post("/api/sessions/rotate", headers=auth_client.csrf_headers)
    assert rot_resp.status_code == 200
    rotated = rot_resp.get_json()["session"]
    assert rotated["rotation_count"] == 1
    assert rotated["masked_ref"] != old_ref

    # Revoke current session -> subsequent API call must return 401
    rev_resp = auth_client.post(f"/api/sessions/{rotated['id']}/revoke", headers=auth_client.csrf_headers)
    assert rev_resp.status_code == 200
    assert rev_resp.get_json()["revoked_current"] is True

    after_rev = auth_client.get("/api/dashboard/metrics")
    assert after_rev.status_code == 401


def test_logout_all_devices(auth_client):
    resp = auth_client.post("/api/sessions/revoke-all", headers=auth_client.csrf_headers)
    assert resp.status_code == 200
    assert resp.get_json()["count"] >= 1

    # Session is now invalidated
    after = auth_client.get("/api/sessions")
    assert after.status_code == 401
