"""
Phase 2 Tests: Cookie Security Analyser
Verifies A-F grading, attribute checks, and zero raw token leakage.
"""


def test_live_cookie_audit_masks_tokens(auth_client):
    resp = auth_client.get("/api/cookies/analyse")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["grade"] in ("A", "B", "C", "D", "F")
    assert 0 <= data["score"] <= 100
    assert len(data["checks"]) == 6
    # Ensure observed cookie values are always redacted
    for ck in data["observed_cookies"]:
        assert "REDACTED" in ck["masked_value"]


def test_simulate_cookie_policy_grades_a_to_f(auth_client):
    # Hardened A grade
    best = auth_client.post(
        "/api/cookies/simulate-policy",
        headers=auth_client.csrf_headers,
        json={
            "httponly": True,
            "secure": True,
            "samesite": "Strict",
            "lifetime_minutes": 30,
            "domain": "",
            "path": "/",
        },
    )
    assert best.status_code == 200
    assert best.get_json()["grade"] == "A"
    assert best.get_json()["score"] == 100

    # Insecure F grade
    worst = auth_client.post(
        "/api/cookies/simulate-policy",
        headers=auth_client.csrf_headers,
        json={
            "httponly": False,
            "secure": False,
            "samesite": "None",
            "lifetime_minutes": 2880,
            "domain": ".example.local",
            "path": "/",
        },
    )
    assert worst.status_code == 200
    assert worst.get_json()["grade"] == "F"
    assert worst.get_json()["score"] < 40
