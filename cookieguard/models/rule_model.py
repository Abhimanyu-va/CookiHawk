"""
Detection Rules, Simulation Runs & System Settings Model
"""

import json
import uuid
from typing import Optional
from cookieguard.database import get_db, utc_now_iso


def list_detection_rules() -> list[dict]:
    """Return all Blue Team detection rules ordered by category and weight."""
    rows = get_db().execute(
        "SELECT * FROM detection_rules ORDER BY id ASC"
    ).fetchall()
    return [dict(r) for r in rows]


def get_rule_by_key(rule_key: str) -> Optional[dict]:
    """Fetch a single detection rule by its rule_key."""
    row = get_db().execute(
        "SELECT * FROM detection_rules WHERE rule_key = ?",
        (rule_key,),
    ).fetchone()
    return dict(row) if row else None


def update_detection_rule(rule_key: str, *, enabled: Optional[bool] = None, risk_weight: Optional[int] = None) -> Optional[dict]:
    """Enable/disable a rule or adjust its configurable risk weight (0-100)."""
    existing = get_rule_by_key(rule_key)
    if not existing:
        return None

    new_enabled = existing["enabled"] if enabled is None else (1 if enabled else 0)
    new_weight = existing["risk_weight"] if risk_weight is None else max(0, min(100, int(risk_weight)))

    db = get_db()
    db.execute(
        """
        UPDATE detection_rules
        SET enabled = ?, risk_weight = ?, updated_at = ?
        WHERE rule_key = ?
        """,
        (new_enabled, new_weight, utc_now_iso(), rule_key),
    )
    db.commit()
    return get_rule_by_key(rule_key)


def get_all_settings() -> dict[str, str]:
    """Load all system settings as a key-value dict."""
    rows = get_db().execute("SELECT key, value FROM system_settings").fetchall()
    return {r["key"]: r["value"] for r in rows}


def update_settings(updates: dict[str, str]) -> dict[str, str]:
    """Persist configurable system settings safely."""
    db = get_db()
    now = utc_now_iso()
    for key, val in updates.items():
        db.execute(
            """
            INSERT INTO system_settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (key, str(val), now),
        )
    db.commit()
    return get_all_settings()


def record_simulation_run(
    *,
    scenario_key: str,
    scenario_name: str,
    expected_detection: bool,
    actual_detection: bool,
    risk_score: int,
    severity: str,
    response_time_ms: float,
    triggered_rules: list[str],
    summary: str,
) -> dict:
    """Record a Red Team / Purple Team simulation execution."""
    run_uid = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now_iso()
    db = get_db()
    db.execute(
        """
        INSERT INTO simulation_runs
        (run_uid, scenario_key, scenario_name, timestamp, expected_detection, actual_detection,
         risk_score, severity, response_time_ms, triggered_rules, summary)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_uid,
            scenario_key,
            scenario_name,
            now,
            1 if expected_detection else 0,
            1 if actual_detection else 0,
            max(0, min(100, int(risk_score))),
            severity,
            round(float(response_time_ms), 2),
            json.dumps(triggered_rules),
            summary,
        ),
    )
    db.commit()
    row = db.execute("SELECT * FROM simulation_runs WHERE run_uid = ?", (run_uid,)).fetchone()
    d = dict(row)
    d["triggered_rules"] = json.loads(d["triggered_rules"])
    return d


def list_simulation_runs(limit: int = 50) -> list[dict]:
    """Return recent simulation execution records."""
    rows = get_db().execute(
        "SELECT * FROM simulation_runs ORDER BY timestamp DESC, id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    results = []
    for r in rows:
        d = dict(r)
        try:
            d["triggered_rules"] = json.loads(d.get("triggered_rules") or "[]")
        except json.JSONDecodeError:
            d["triggered_rules"] = []
        results.append(d)
    return results
