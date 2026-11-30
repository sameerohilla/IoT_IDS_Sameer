from __future__ import annotations

import json
from pathlib import Path

import pytest

from iot_ai_ids.config import Settings
from iot_ai_ids.pipeline import run_pipeline
from iot_ai_ids.response import simulate_response
from iot_ai_ids.storage import Database

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = PROJECT_ROOT / "data/samples/iot_device_logs.jsonl"
RULES = PROJECT_ROOT / "rules/device_log_rules.yml"


def test_device_logs_across_exports_and_reimports(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path, device_rules_path=RULES)
    lines = SAMPLE.read_text(encoding="utf-8").splitlines(keepends=True)
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.NDJSON"
    first.write_text("".join(lines[:3]), encoding="utf-8")
    second.write_text("".join(lines[3:]), encoding="utf-8")

    assert run_pipeline(settings, first).total_alerts == 0
    result = run_pipeline(settings, second)
    assert (result.normalized_events, result.rule_alerts, result.incidents) == (3, 2, 2)
    assert result.model_alerts == 0
    assert not settings.model_path.exists()

    database = Database(settings.database_path)
    alert = database.query_df(
        "SELECT alert_id, evidence_json FROM alerts WHERE detector_name = 'Repeated failed sign-ins'"
    ).iloc[0]
    assert json.loads(alert["evidence_json"])["observed"] == 3
    incident_id = database.scalar(
        "SELECT incident_id FROM incident_alerts WHERE alert_id = ?", [alert["alert_id"]]
    )
    database.update_incident_status(incident_id, "investigating")
    simulate_response(database, incident_id, "ISOLATE_DEVICE", actor="pytest")

    later = tmp_path / "combined.jsonl"
    extra = json.loads(lines[3])
    extra["timestamp"] = "2026-10-06T09:03:00+00:00"
    later.write_text("".join(lines) + "\n" + json.dumps(extra), encoding="utf-8")
    run_pipeline(settings, later)
    run_pipeline(settings, later)
    assert database.scalar("SELECT COUNT(*) FROM events") == 7
    assert database.scalar("SELECT COUNT(*) FROM alerts") == 2
    assert database.scalar("SELECT COUNT(*) FROM incident_alerts") == 2
    assert database.scalar("SELECT COUNT(*) FROM incidents WHERE status = 'investigating'") == 1
    evidence = database.scalar(
        "SELECT evidence_json FROM alerts WHERE alert_id = ?", [alert["alert_id"]]
    )
    assert json.loads(evidence)["observed"] == 4
    database.clear_analytics(preserve_device_logs=True)
    assert database.scalar("SELECT COUNT(*) FROM actions") == 1
    assert database.scalar("SELECT COUNT(*) FROM incidents") == 2


def test_invalid_device_log_reports_line_before_importing(tmp_path: Path) -> None:
    settings = Settings(project_root=tmp_path, device_rules_path=RULES)
    source = tmp_path / "invalid.jsonl"
    valid = SAMPLE.read_text(encoding="utf-8").splitlines()[0]
    source.write_text(valid + "\n{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Device log line 2: timestamp"):
        run_pipeline(settings, source)

    assert not settings.database_path.exists()
