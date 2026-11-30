from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any

import duckdb
import pandas as pd

from .domain import utc_now


class Database:
    """Small local analytical store for the single-user MVP."""

    def __init__(
        self, path: str | Path, *, connection: duckdb.DuckDBPyConnection | None = None
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = connection

    def connect(self) -> duckdb.DuckDBPyConnection:
        return duckdb.connect(str(self.path))

    def _session(self):
        if self._connection is not None:
            return nullcontext(self._connection)
        return self.connect()

    @contextmanager
    def transaction(self) -> Iterator[Database]:
        with self.connect() as connection:
            connection.begin()
            try:
                yield Database(self.path, connection=connection)
            except BaseException:
                connection.rollback()
                raise
            else:
                connection.commit()

    def initialize(self) -> None:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS assets (
                asset_id VARCHAR PRIMARY KEY,
                asset_name VARCHAR,
                asset_type VARCHAR,
                manufacturer VARCHAR,
                model VARCHAR,
                firmware_version VARCHAR,
                ip_address VARCHAR,
                mac_address VARCHAR,
                site VARCHAR,
                network_zone VARCHAR,
                owner VARCHAR,
                criticality VARCHAR,
                payment_enabled BOOLEAN,
                last_seen TIMESTAMP
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS events (
                event_id VARCHAR PRIMARY KEY,
                timestamp TIMESTAMP,
                ingested_at TIMESTAMP,
                source_name VARCHAR,
                asset_id VARCHAR,
                device_id VARCHAR,
                src_ip VARCHAR,
                src_port INTEGER,
                dst_ip VARCHAR,
                dst_port INTEGER,
                protocol VARCHAR,
                service VARCHAR,
                event_type VARCHAR,
                duration DOUBLE,
                packets BIGINT,
                bytes_in BIGINT,
                bytes_out BIGINT,
                connection_state VARCHAR,
                raw_record_id VARCHAR,
                collection_mode VARCHAR,
                ground_truth_label VARCHAR,
                ground_truth_attack_type VARCHAR,
                raw_json VARCHAR
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id VARCHAR PRIMARY KEY,
                event_id VARCHAR,
                timestamp TIMESTAMP,
                asset_id VARCHAR,
                src_ip VARCHAR,
                detector_type VARCHAR,
                detector_name VARCHAR,
                severity VARCHAR,
                confidence DOUBLE,
                risk_score DOUBLE,
                explanation VARCHAR,
                status VARCHAR,
                evidence_json VARCHAR
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id VARCHAR PRIMARY KEY,
                created_at TIMESTAMP,
                updated_at TIMESTAMP,
                asset_id VARCHAR,
                primary_src_ip VARCHAR,
                title VARCHAR,
                severity VARCHAR,
                risk_score DOUBLE,
                alert_count INTEGER,
                status VARCHAR,
                assignee VARCHAR,
                summary VARCHAR
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS incident_alerts (
                incident_id VARCHAR,
                alert_id VARCHAR,
                PRIMARY KEY (incident_id, alert_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS actions (
                action_id VARCHAR PRIMARY KEY,
                incident_id VARCHAR,
                action_type VARCHAR,
                mode VARCHAR,
                actor VARCHAR,
                reason VARCHAR,
                requested_at TIMESTAMP,
                executed_at TIMESTAMP,
                result VARCHAR
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS model_runs (
                run_id VARCHAR PRIMARY KEY,
                trained_at TIMESTAMP,
                model_version VARCHAR,
                training_rows INTEGER,
                feature_count INTEGER,
                metrics_json VARCHAR
            )
            """,
        ]
        with self._session() as connection:
            for statement in statements:
                connection.execute(statement)

    def _upsert_frame(
        self,
        table: str,
        frame: pd.DataFrame,
        columns: list[str],
        *,
        preserve: tuple[str, ...] = (),
    ) -> int:
        if frame.empty:
            return 0
        prepared = frame.copy()
        for column in columns:
            if column not in prepared:
                prepared[column] = None
        prepared = prepared[columns]
        selected = ", ".join(columns)
        if preserve:
            updates = ", ".join(f"{col} = excluded.{col}" for col in columns if col not in preserve)
            conflict = f"ON CONFLICT DO UPDATE SET {updates}" if updates else "ON CONFLICT DO NOTHING"
            statement = (
                f"INSERT INTO {table} ({selected}) SELECT {selected} FROM incoming_frame {conflict}"
            )
        else:
            statement = (
                f"INSERT OR REPLACE INTO {table} ({selected}) SELECT {selected} FROM incoming_frame"
            )
        with self._session() as connection:
            connection.register("incoming_frame", prepared)
            try:
                connection.execute(statement)
            finally:
                connection.unregister("incoming_frame")
        return len(prepared)

    def upsert_events(self, events: pd.DataFrame, *, append_only: bool = False) -> int:
        columns = [
            "event_id",
            "timestamp",
            "ingested_at",
            "source_name",
            "asset_id",
            "device_id",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "service",
            "event_type",
            "duration",
            "packets",
            "bytes_in",
            "bytes_out",
            "connection_state",
            "raw_record_id",
            "collection_mode",
            "ground_truth_label",
            "ground_truth_attack_type",
            "raw_json",
        ]
        return self._upsert_frame(
            "events", events, columns, preserve=tuple(columns) if append_only else ()
        )

    def upsert_assets_from_events(self, events: pd.DataFrame) -> int:
        if events.empty:
            return 0
        latest = events.sort_values("timestamp").groupby("asset_id", as_index=False).tail(1).copy()
        assets = pd.DataFrame(
            {
                "asset_id": latest["asset_id"],
                "asset_name": latest["device_id"],
                "asset_type": latest["device_id"].map(_infer_asset_type),
                "manufacturer": "Unknown",
                "model": "Dataset asset",
                "firmware_version": "Unknown",
                "ip_address": latest["src_ip"],
                "mac_address": None,
                "site": "Demo Lab",
                "network_zone": "IoT VLAN",
                "owner": "Project Lab",
                "criticality": latest["device_id"].map(_infer_criticality),
                "payment_enabled": latest["device_id"].str.contains(
                    "vending", case=False, na=False
                ),
                "last_seen": latest["timestamp"],
            }
        )
        return self._upsert_frame(
            "assets",
            assets,
            [
                "asset_id",
                "asset_name",
                "asset_type",
                "manufacturer",
                "model",
                "firmware_version",
                "ip_address",
                "mac_address",
                "site",
                "network_zone",
                "owner",
                "criticality",
                "payment_enabled",
                "last_seen",
            ],
        )

    def upsert_alerts(self, alerts: pd.DataFrame, *, preserve_status: bool = False) -> int:
        prepared = alerts.copy()
        if "evidence_json" in prepared:
            prepared["evidence_json"] = prepared["evidence_json"].map(
                lambda value: value if isinstance(value, str) else json.dumps(value, default=str)
            )
        return self._upsert_frame(
            "alerts",
            prepared,
            [
                "alert_id",
                "event_id",
                "timestamp",
                "asset_id",
                "src_ip",
                "detector_type",
                "detector_name",
                "severity",
                "confidence",
                "risk_score",
                "explanation",
                "status",
                "evidence_json",
            ],
            preserve=("alert_id", "status") if preserve_status else (),
        )

    def upsert_incidents(
        self, incidents: pd.DataFrame, links: pd.DataFrame, *, preserve_status: bool = False
    ) -> int:
        count = self._upsert_frame(
            "incidents",
            incidents,
            [
                "incident_id",
                "created_at",
                "updated_at",
                "asset_id",
                "primary_src_ip",
                "title",
                "severity",
                "risk_score",
                "alert_count",
                "status",
                "assignee",
                "summary",
            ],
            preserve=("incident_id", "status", "assignee") if preserve_status else (),
        )
        self._upsert_frame("incident_alerts", links, ["incident_id", "alert_id"])
        return count

    def insert_action(self, action: dict[str, Any]) -> None:
        self._upsert_frame("actions", pd.DataFrame([action]), list(action.keys()))

    def insert_model_run(self, run: dict[str, Any]) -> None:
        prepared = dict(run)
        prepared["metrics_json"] = json.dumps(prepared["metrics_json"], default=str)
        self._upsert_frame("model_runs", pd.DataFrame([prepared]), list(prepared.keys()))

    def clear_analytics(self, *, preserve_device_logs: bool = False) -> None:
        incident_filter = alert_filter = ""
        if preserve_device_logs:
            device_alerts = """
                SELECT a.alert_id FROM alerts a JOIN events e USING (event_id)
                WHERE e.collection_mode = 'device_log'
            """
            alert_filter = f"WHERE alert_id NOT IN ({device_alerts})"
            incident_filter = f"""
                WHERE incident_id NOT IN (
                    SELECT incident_id FROM incident_alerts WHERE alert_id IN ({device_alerts})
                )
            """
        with self.transaction() as transaction, transaction._session() as connection:
            connection.execute(f"DELETE FROM actions {incident_filter}")
            connection.execute(f"DELETE FROM incidents {incident_filter}")
            connection.execute(f"DELETE FROM incident_alerts {alert_filter}")
            connection.execute(f"DELETE FROM alerts {alert_filter}")

    def clear_all(self) -> None:
        with self.connect() as connection:
            for table in (
                "incident_alerts",
                "actions",
                "incidents",
                "alerts",
                "events",
                "assets",
                "model_runs",
            ):
                connection.execute(f"DELETE FROM {table}")

    def query_df(self, query: str, params: Iterable[Any] | None = None) -> pd.DataFrame:
        with self._session() as connection:
            return connection.execute(query, list(params or [])).fetchdf()

    def scalar(self, query: str, params: Iterable[Any] | None = None) -> Any:
        with self._session() as connection:
            row = connection.execute(query, list(params or [])).fetchone()
        return row[0] if row else None

    def update_incident_status(self, incident_id: str, status: str) -> None:
        allowed = {"new", "investigating", "contained", "closed"}
        if status not in allowed:
            raise ValueError(f"Unsupported incident status: {status}")
        with self.connect() as connection:
            connection.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE incident_id = ?",
                [status, utc_now(), incident_id],
            )


def _infer_asset_type(device_id: str) -> str:
    value = str(device_id).lower()
    if "vending" in value:
        return "Vending machine"
    if "camera" in value:
        return "IP camera"
    if "sensor" in value:
        return "Environmental sensor"
    if "gateway" in value:
        return "IoT gateway"
    return "IoT device"


def _infer_criticality(device_id: str) -> str:
    value = str(device_id).lower()
    return "high" if "vending" in value or "gateway" in value else "medium"
