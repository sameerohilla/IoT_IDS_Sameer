from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    project_root: Path = PROJECT_ROOT
    database_path: Path | None = None
    model_path: Path | None = None
    metrics_path: Path | None = None
    rules_path: Path | None = None
    sample_path: Path | None = None
    classifier_threshold: float = 0.68
    anomaly_threshold: float = 0.72
    incident_window_minutes: int = 5
    device_rules_path: Path | None = None

    def __post_init__(self) -> None:
        root = Path(self.project_root).resolve()
        object.__setattr__(self, "project_root", root)
        object.__setattr__(
            self, "database_path", self.database_path or root / "data/iot_ai_ids.duckdb"
        )
        object.__setattr__(self, "model_path", self.model_path or root / "models/ids_bundle.joblib")
        object.__setattr__(self, "metrics_path", self.metrics_path or root / "models/metrics.json")
        object.__setattr__(self, "rules_path", self.rules_path or root / "rules/network_rules.yml")
        object.__setattr__(
            self, "sample_path", self.sample_path or root / "data/samples/iot_network_sample.csv"
        )
        object.__setattr__(
            self, "device_rules_path", self.device_rules_path or root / "rules/device_log_rules.yml"
        )

    def ensure_directories(self) -> None:
        for path in (
            Path(self.database_path).parent,
            Path(self.model_path).parent,
            Path(self.sample_path).parent,
            self.project_root / "data/raw",
            self.project_root / "data/processed",
        ):
            path.mkdir(parents=True, exist_ok=True)


def get_settings(project_root: Path | None = None) -> Settings:
    return Settings(project_root=project_root or PROJECT_ROOT)
