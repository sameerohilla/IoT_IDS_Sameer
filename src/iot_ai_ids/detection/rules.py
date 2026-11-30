from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd
import yaml

from ..domain import SEVERITY_SCORES, stable_id


class RuleEngine:
    def __init__(self, rules: list[dict[str, Any]]) -> None:
        self.rules = rules

    @classmethod
    def from_yaml(cls, path: str | Path) -> RuleEngine:
        with Path(path).open("r", encoding="utf-8") as handle:
            rules = yaml.safe_load(handle) or []
        if not isinstance(rules, list):
            raise TypeError("Rule file must contain a list of rule objects")
        required = {"id", "title", "type", "metric", "operator", "severity"}
        for rule in rules:
            missing = required - set(rule)
            if missing:
                raise ValueError(
                    f"Rule {rule.get('id', '<unknown>')} is missing: {sorted(missing)}"
                )
        return cls(rules)

    def evaluate(self, events: pd.DataFrame) -> pd.DataFrame:
        alerts: list[dict[str, Any]] = []
        if events.empty:
            return pd.DataFrame()
        working = events.copy()
        working["timestamp"] = pd.to_datetime(working["timestamp"])
        for rule in self.rules:
            event_type = rule.get("event_type")
            if event_type and "event_type" not in working:
                continue
            matching = working.loc[working["event_type"] == event_type] if event_type else working
            if rule["type"] == "event":
                alerts.extend(self._event_alerts(matching, rule))
            elif rule["type"] == "aggregate":
                alerts.extend(self._aggregate_alerts(matching, rule))
            else:
                raise ValueError(f"Unsupported rule type: {rule['type']}")
        return pd.DataFrame(alerts)

    def _event_alerts(self, events: pd.DataFrame, rule: dict[str, Any]) -> list[dict[str, Any]]:
        metric = rule["metric"]
        if metric not in events:
            return []
        matched = _apply_operator(events[metric], rule)
        output: list[dict[str, Any]] = []
        for row in events.loc[matched].itertuples(index=False):
            observed = getattr(row, metric)
            evidence = {
                "rule_id": rule["id"],
                "metric": metric,
                "observed": _native(observed),
                "operator": rule["operator"],
                "threshold": rule.get("threshold"),
                "values": rule.get("values"),
            }
            output.append(self._alert_record(row, rule, observed, evidence))
        return output

    def _aggregate_alerts(self, events: pd.DataFrame, rule: dict[str, Any]) -> list[dict[str, Any]]:
        group_by = rule.get("group_by", "src_ip")
        if group_by not in events:
            return []
        window_seconds = int(rule.get("window_seconds", 60))
        working = events.copy()
        working["window_start"] = working["timestamp"].dt.floor(f"{window_seconds}s")
        grouped = working.groupby([group_by, "window_start"], dropna=False, sort=True)
        output: list[dict[str, Any]] = []
        for (group_value, window_start), group in grouped:
            metric = rule["metric"]
            if metric == "event_count":
                observed = len(group)
            elif metric == "distinct_dst_port":
                observed = int(group["dst_port"].nunique())
            elif metric == "sum_bytes_out":
                observed = int(group["bytes_out"].sum())
            else:
                raise ValueError(f"Unsupported aggregate metric: {metric}")
            if not _compare_scalar(observed, rule):
                continue
            representative = group.sort_values("timestamp").iloc[-1]
            evidence = {
                "rule_id": rule["id"],
                "metric": metric,
                "observed": observed,
                "operator": rule["operator"],
                "threshold": rule.get("threshold"),
                "group_by": group_by,
                "group_value": str(group_value),
                "window_start": str(window_start),
                "window_seconds": window_seconds,
                "related_event_ids": group["event_id"].tail(25).tolist(),
            }
            if event_type := rule.get("event_type"):
                evidence["event_type"] = event_type
            output.append(self._alert_record(representative, rule, observed, evidence))
        return output

    @staticmethod
    def _alert_record(
        row: Any,
        rule: dict[str, Any],
        observed: object,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        threshold = float(rule.get("threshold", 1) or 1)
        if isinstance(observed, (int, float)) and rule["operator"] == "greater_than":
            confidence = min(1.0, 0.55 + 0.45 * float(observed) / max(threshold * 2, 1))
        else:
            confidence = SEVERITY_SCORES.get(rule["severity"], 0.5)
        window_key = evidence.get("window_start", "event")
        # Keep the device alert stable when another record arrives in its window.
        anchor = evidence["group_value"] if "event_type" in evidence else row.event_id
        return {
            "alert_id": stable_id("alert", rule["id"], anchor, window_key),
            "event_id": row.event_id,
            "timestamp": row.timestamp,
            "asset_id": row.asset_id,
            "src_ip": row.src_ip,
            "detector_type": "rule",
            "detector_name": rule["title"],
            "severity": rule["severity"],
            "confidence": round(confidence, 4),
            "risk_score": round(SEVERITY_SCORES.get(rule["severity"], 0.5) * 25, 2),
            "explanation": f"{rule['description']} Observed {observed} for {rule['metric']}.",
            "status": "new",
            "evidence_json": evidence,
            "rule_score": SEVERITY_SCORES.get(rule["severity"], 0.5),
        }


def _apply_operator(values: pd.Series, rule: dict[str, Any]) -> pd.Series:
    operator = rule["operator"]
    if operator == "greater_than":
        return pd.to_numeric(values, errors="coerce").fillna(0) > float(rule["threshold"])
    if operator == "greater_than_or_equal":
        return pd.to_numeric(values, errors="coerce").fillna(0) >= float(rule["threshold"])
    if operator == "equals":
        return values.astype(str) == str(rule["value"])
    if operator == "in":
        expected = {str(value) for value in rule.get("values", [])}
        return values.astype(str).isin(expected)
    raise ValueError(f"Unsupported operator: {operator}")


def _compare_scalar(observed: float, rule: dict[str, Any]) -> bool:
    operator = rule["operator"]
    if operator == "greater_than":
        return observed > float(rule["threshold"])
    if operator == "greater_than_or_equal":
        return observed >= float(rule["threshold"])
    if operator == "equals":
        return observed == float(rule["value"])
    raise ValueError(f"Unsupported aggregate operator: {operator}")


def _native(value: object) -> object:
    return value.item() if hasattr(value, "item") else value
