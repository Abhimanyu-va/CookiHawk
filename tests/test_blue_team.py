"""
Phase 4 Tests: Blue Team – Detection Engine & Risk Scoring
Verifies 0-100 risk tiers, rule toggling, weight updates, and transparent reasons.
"""


def test_blue_team_risk_classification_and_reasons(auth_client):
    # Critical scenario: IP change + UA change + invalid ID
    resp = auth_client.post(
        "/api/blue-team/evaluate",
        headers=auth_client.csrf_headers,
        json={
            "ip_changed": True,
            "baseline_ip": "192.0.2.10",
            "source_ip": "198.51.100.77",
            "user_agent_changed": True,
            "baseline_user_agent": "Chrome",
            "user_agent": "curl/8.0",
            "invalid_session_id": True,
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["severity"] == "Critical"
    assert data["risk_score"] >= 75
    assert len(data["reasons"]) == 3
    assert data["action_taken"] == "Session Blocked"


def test_disabling_rule_changes_detection_outcome(auth_client):
    # Disable expired_session rule
    upd = auth_client.put(
        "/api/blue-team/rules/expired_session",
        headers=auth_client.csrf_headers,
        json={"enabled": False},
    )
    assert upd.status_code == 200
    assert upd.get_json()["rule"]["enabled"] == 0

    # Running expired_session simulation should now report missed detection!
    sim = auth_client.post(
        "/api/red-team/run",
        headers=auth_client.csrf_headers,
        json={"scenario_key": "expired_session"},
    )
    assert sim.status_code == 200
    body = sim.get_json()
    assert body["actual"]["detected"] is False
    assert body["detection_matched"] is False
    assert body["actual"]["risk_score"] == 0

    # Re-enable rule
    auth_client.put(
        "/api/blue-team/rules/expired_session",
        headers=auth_client.csrf_headers,
        json={"enabled": True},
    )
