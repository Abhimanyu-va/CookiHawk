"""
Phase 3 Tests: Red Team – Synthetic Attack Simulation Lab
Verifies all 8 scenarios execute using mock tokens, produce SIMULATED events,
and accurately compare expected vs actual detection.
"""


def test_list_all_eight_scenarios(auth_client):
    resp = auth_client.get("/api/red-team/scenarios")
    assert resp.status_code == 200
    scenarios = resp.get_json()["scenarios"]
    assert len(scenarios) == 8
    keys = {s["key"] for s in scenarios}
    assert keys == {
        "session_hijacking",
        "session_replay",
        "session_fixation",
        "cookie_tampering",
        "expired_session",
        "concurrent_abuse",
        "suspicious_device",
        "abnormal_geolocation",
    }


def test_run_every_simulation_scenario(auth_client):
    scenarios = auth_client.get("/api/red-team/scenarios").get_json()["scenarios"]
    for sc in scenarios:
        res = auth_client.post(
            "/api/red-team/run",
            headers=auth_client.csrf_headers,
            json={"scenario_key": sc["key"]},
        )
        assert res.status_code == 200
        body = res.get_json()
        assert body["masked_mock_token"].startswith("mock_tok_...")
        assert body["generated_event"]["event_source"] == "SIMULATED"
        assert body["actual"]["detected"] is True
        assert body["detection_matched"] is True
        assert 0 <= body["actual"]["risk_score"] <= 100
