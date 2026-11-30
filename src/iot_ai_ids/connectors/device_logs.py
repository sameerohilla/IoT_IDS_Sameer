from __future__ import annotations

import json
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path

import pandas as pd

from ..domain import stable_id
from .base import BaseConnector, ConnectorHealth

DEVICE_LOG_SUFFIXES = {".jsonl", ".ndjson"}
REQUIRED_FIELDS = ("timestamp", "device_id", "event_type")
OPTIONAL_FIELDS = ("record_id", "src_ip", "message")


class DeviceLogConnector(BaseConnector):
    collection_mode = "device_log"

    def __init__(self, path: str | Path, *, name: str) -> None:
        self.path = Path(path)
        self.name = name

    def test_connection(self) -> ConnectorHealth:
        try:
            self.collect_events(limit=1)
        except (OSError, ValueError) as error:
            return ConnectorHealth(False, str(error))
        return ConnectorHealth(True, "Readable JSON Lines device log")

    def collect_events(self, limit: int | None = None) -> pd.DataFrame:
        if self.path.suffix.lower() not in DEVICE_LOG_SUFFIXES:
            raise ValueError("Device logs must use a .jsonl or .ndjson extension")
        if limit is not None and limit < 1:
            raise ValueError("Device log limit must be at least 1")
        with self.path.open(encoding="utf-8-sig") as stream:
            lines = ((number, line) for number, line in enumerate(stream, 1) if line.strip())
            records = [_parse_record(line, number) for number, line in islice(lines, limit)]
        if not records:
            raise ValueError("Device log contains no events")
        return pd.DataFrame(records)


def _parse_record(line: str, number: int) -> dict[str, str]:
    try:
        value = json.loads(line)
        if not isinstance(value, dict):
            raise TypeError("expected a JSON object")
        record = {}
        for field in (*REQUIRED_FIELDS, *OPTIONAL_FIELDS):
            text = value.get(field)
            if field in OPTIONAL_FIELDS and (text is None or text == ""):
                continue
            if not isinstance(text, str) or not text.strip():
                raise ValueError(f"{field} must be a nonempty string")
            record[field] = text.strip()
        timestamp = datetime.fromisoformat(record["timestamp"])
        if timestamp.tzinfo is None:
            raise ValueError("timestamp must include a timezone, such as Z for UTC")
        timestamp = timestamp.astimezone(UTC)
        pd.Timestamp(timestamp).as_unit("ns")
        record["timestamp"] = timestamp.isoformat(timespec="microseconds")
        record["event_type"] = record["event_type"].lower()
        record["raw_record_id"] = stable_id(
            "device-log",
            record["device_id"].lower(),
            record["timestamp"],
            record.get("record_id") or json.dumps(record, sort_keys=True),
        )
        return record
    except (TypeError, ValueError, OverflowError) as error:
        raise ValueError(f"Device log line {number}: {error}") from error
