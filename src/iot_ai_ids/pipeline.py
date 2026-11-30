from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from time import perf_counter

import pandas as pd

from .config import Settings
from .connectors import DEVICE_LOG_SUFFIXES, CsvConnector, DeviceLogConnector
from .detection.ml import load_model_bundle, model_alerts, train_model_bundle
from .detection.rules import RuleEngine
from .domain import stable_id
from .incidents import correlate_incidents
from .normalization import normalize_events
from .risk import attach_risk_scores
from .storage import Database


@dataclass(frozen=True)
class PipelineResult:
    source_path: str
    raw_events: int
    normalized_events: int
    rule_alerts: int
    model_alerts: int
    total_alerts: int
    incidents: int
    assets: int
    model_trained: bool
    elapsed_seconds: float

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def run_pipeline(
    settings: Settings,
    source_path: str | Path,
    *,
    source_name: str | None = None,
    collection_mode: str = "replay",
    limit: int | None = None,
    retrain: bool = False,
    reset_analytics: bool = True,
) -> PipelineResult:
    path = Path(source_path)
    if path.suffix.lower() in DEVICE_LOG_SUFFIXES:
        if retrain:
            raise ValueError("Device logs use device rules. Turn off network model retraining.")
        device_connector = DeviceLogConnector(
            path, name=path.name if source_name is None else source_name
        )
        return _import_device_logs(settings, device_connector, limit=limit)

    started = perf_counter()
    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()

    source_name = "iot-network-csv" if source_name is None else source_name
    connector = CsvConnector(path, name=source_name, collection_mode=collection_mode)
    raw = connector.collect_events(limit=limit)
    events = normalize_events(raw, source_name=source_name, collection_mode=collection_mode)
    database.upsert_events(events)
    database.upsert_assets_from_events(events)
    if reset_analytics:
        database.clear_analytics(preserve_device_logs=True)

    rule_engine = RuleEngine.from_yaml(settings.rules_path)
    rule_alerts = rule_engine.evaluate(events)

    trained = retrain or not Path(settings.model_path).exists()
    if trained:
        bundle, metrics = train_model_bundle(
            events,
            model_path=settings.model_path,
            metrics_path=settings.metrics_path,
        )
        database.insert_model_run(
            {
                "run_id": stable_id("model-run", metrics["trained_at"], metrics["training_rows"]),
                "trained_at": pd.Timestamp(metrics["trained_at"]),
                "model_version": metrics["model_version"],
                "training_rows": metrics["training_rows"],
                "feature_count": metrics["feature_count"],
                "metrics_json": metrics,
            }
        )
    else:
        bundle = load_model_bundle(settings.model_path)

    predictions = bundle.predict(events)
    scored = attach_risk_scores(predictions, rule_alerts)
    learned_alerts = model_alerts(
        scored,
        classifier_threshold=settings.classifier_threshold,
        anomaly_threshold=settings.anomaly_threshold,
    )
    risk_lookup = scored.set_index("event_id")["risk_score"].to_dict()
    if not rule_alerts.empty:
        rule_alerts["risk_score"] = (
            rule_alerts["event_id"].map(risk_lookup).fillna(rule_alerts["risk_score"])
        )
    if not learned_alerts.empty:
        learned_alerts["risk_score"] = learned_alerts["event_id"].map(risk_lookup).fillna(0.0)
    all_alerts = pd.concat(
        [
            rule_alerts.drop(columns=["rule_score"], errors="ignore"),
            learned_alerts,
        ],
        ignore_index=True,
    )
    if not all_alerts.empty:
        database.upsert_alerts(all_alerts)

    incidents, links = correlate_incidents(
        all_alerts,
        events,
        window_minutes=settings.incident_window_minutes,
    )
    if not incidents.empty:
        database.upsert_incidents(incidents, links)

    assets = int(database.scalar("SELECT COUNT(*) FROM assets") or 0)
    return PipelineResult(
        source_path=str(Path(source_path).resolve()),
        raw_events=len(raw),
        normalized_events=len(events),
        rule_alerts=len(rule_alerts),
        model_alerts=len(learned_alerts),
        total_alerts=len(all_alerts),
        incidents=len(incidents),
        assets=assets,
        model_trained=trained,
        elapsed_seconds=round(perf_counter() - started, 3),
    )


def _import_device_logs(
    settings: Settings, connector: DeviceLogConnector, *, limit: int | None
) -> PipelineResult:
    started = perf_counter()
    raw = connector.collect_events(limit=limit)
    events = normalize_events(
        raw, source_name=connector.name, collection_mode=connector.collection_mode
    )
    events["event_id"] = events["raw_record_id"].map(lambda record_id: stable_id("event", record_id))
    events = events.drop_duplicates("event_id")
    engine = RuleEngine.from_yaml(settings.device_rules_path)

    settings.ensure_directories()
    database = Database(settings.database_path)
    with database.transaction() as transaction:
        transaction.initialize()
        transaction.upsert_events(events, append_only=True)
        history = transaction.query_df(
            "SELECT * FROM events WHERE asset_id IN (SELECT unnest(?)) ORDER BY timestamp, event_id",
            [events["asset_id"].unique().tolist()],
        )
        transaction.upsert_assets_from_events(history)
        device_history = history.loc[history["collection_mode"] == connector.collection_mode]
        alerts = engine.evaluate(device_history)
        incidents, links = correlate_incidents(
            alerts, device_history, window_minutes=settings.incident_window_minutes, device_logs=True
        )
        transaction.upsert_alerts(
            alerts.drop(columns=["rule_score"], errors="ignore"), preserve_status=True
        )
        transaction.upsert_incidents(incidents, links, preserve_status=True)
        assets = int(transaction.scalar("SELECT COUNT(*) FROM assets") or 0)

    return PipelineResult(
        source_path=str(connector.path.resolve()),
        raw_events=len(raw),
        normalized_events=len(events),
        rule_alerts=len(alerts),
        model_alerts=0,
        total_alerts=len(alerts),
        incidents=len(incidents),
        assets=assets,
        model_trained=False,
        elapsed_seconds=round(perf_counter() - started, 3),
    )
