"""
Phase 5 & 6 Tests: SIEM Logs, Exports, Alerts, Settings, PDF Report, and All UI Pages
"""


def test_all_sidebar_pages_render(auth_client):
    routes = [
        "/",
        "/red-team",
        "/blue-team",
        "/purple-team",
        "/cookie-analyser",
        "/sessions",
        "/alerts",
        "/logs",
        "/reports",
        "/settings",
    ]
    for path in routes:
        resp = auth_client.get(path)
        assert resp.status_code == 200, f"Route {path} returned {resp.status_code}"


def test_siem_logs_filtering_and_exports(auth_client):
    # Filter SIMULATED events
    sim_resp = auth_client.get("/api/logs?event_source=SIMULATED")
    assert sim_resp.status_code == 200
    sim_events = sim_resp.get_json()["events"]
    assert len(sim_events) >= 1
    assert all(e["event_source"] == "SIMULATED" for e in sim_events)

    # CSV export
    csv_resp = auth_client.get("/api/logs/export?format=csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    csv_text = csv_resp.get_data(as_text=True)
    assert "Timestamp,Event ID,Event Source,Username" in csv_text

    # JSON export
    json_resp = auth_client.get("/api/logs/export?format=json")
    assert json_resp.status_code == 200
    assert "application/json" in json_resp.content_type
    payload = json_resp.get_json()
    assert payload["exported_count"] == len(payload["events"])


def test_alerts_triage_and_settings(auth_client):
    alerts = auth_client.get("/api/alerts").get_json()["alerts"]
    assert len(alerts) >= 1
    uid = alerts[0]["alert_uid"]

    upd = auth_client.put(
        f"/api/alerts/{uid}",
        headers=auth_client.csrf_headers,
        json={"status": "resolved"},
    )
    assert upd.status_code == 200
    assert upd.get_json()["status"] == "resolved"

    # Settings read and update
    s_upd = auth_client.put(
        "/api/settings",
        headers=auth_client.csrf_headers,
        json={"max_concurrent_sessions": "4"},
    )
    assert s_upd.status_code == 200
    assert s_upd.get_json()["settings"]["max_concurrent_sessions"] == "4"


def test_pdf_incident_report_generation(auth_client):
    prev = auth_client.get("/api/reports/preview")
    assert prev.status_code == 200
    assert "owasp_categories" in prev.get_json()

    pdf_resp = auth_client.get("/api/reports/download")
    assert pdf_resp.status_code == 200
    assert pdf_resp.content_type == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF")
    assert len(pdf_resp.data) > 1500
