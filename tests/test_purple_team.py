"""
Phase 5 Tests: Purple Team Security Validation
Verifies detection coverage, false positive rate on labelled normal events,
dynamic coverage changes when toggling rules, and before/after remediation metrics.
"""


def test_purple_team_validation_baseline(auth_client):
    resp = auth_client.get("/api/purple-team/validate")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total_scenarios"] == 8
    assert data["detected_scenarios"] == 8
    assert data["missed_scenarios"] == 0
    assert data["detection_coverage_pct"] == 100.0
    assert data["false_positive_rate_pct"] == 0.0
    assert "before_after" in data
    assert data["before_after"]["before_remediation"]["cookie_grade"] == "F"
    assert data["before_after"]["after_remediation"]["cookie_grade"] == "A"


def test_purple_team_coverage_drops_when_rule_disabled(auth_client):
    # Disable expired_session rule
    auth_client.put(
        "/api/blue-team/rules/expired_session",
        headers=auth_client.csrf_headers,
        json={"enabled": False},
    )

    resp = auth_client.get("/api/purple-team/validate")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["missed_scenarios"] == 1
    assert data["detected_scenarios"] == 7
    assert data["detection_coverage_pct"] == 87.5

    # Re-enable rule
    auth_client.put(
        "/api/blue-team/rules/expired_session",
        headers=auth_client.csrf_headers,
        json={"enabled": True},
    )
