from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import get_settings
from .pipeline import run_pipeline
from .sample_data import ensure_sample_dataset
from .storage import Database


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="iot-ai-ids", description="IoT AI IDS local IDS/SIEM tools")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Create local directories and database tables")
    sample = subparsers.add_parser("sample", help="Generate the deterministic IoT sample dataset")
    sample.add_argument("--overwrite", action="store_true")

    demo = subparsers.add_parser(
        "demo", help="Build the full sample dataset, model, alerts, and incidents"
    )
    demo.add_argument("--no-retrain", action="store_true")

    run = subparsers.add_parser("run", help="Import network CSV/TSV or device JSON Lines logs")
    run.add_argument("input", type=Path)
    run.add_argument("--source-name")
    run.add_argument("--limit", type=int)
    run.add_argument("--retrain", action="store_true")

    subparsers.add_parser("status", help="Show stored record counts")
    subparsers.add_parser("reset", help="Delete local database rows; keeps source files and models")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()

    if args.command == "init":
        print(f"Initialized IoT AI IDS at {settings.project_root}")
        return 0
    if args.command == "sample":
        path = ensure_sample_dataset(settings.sample_path, overwrite=args.overwrite)
        print(f"Sample dataset ready: {path}")
        return 0
    if args.command == "demo":
        path = ensure_sample_dataset(settings.sample_path)
        result = run_pipeline(settings, path, retrain=not args.no_retrain)
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    if args.command == "run":
        result = run_pipeline(
            settings,
            args.input,
            source_name=args.source_name,
            limit=args.limit,
            retrain=args.retrain,
        )
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    if args.command == "status":
        counts = {
            table: int(database.scalar(f"SELECT COUNT(*) FROM {table}") or 0)
            for table in ("assets", "events", "alerts", "incidents", "actions", "model_runs")
        }
        print(json.dumps(counts, indent=2))
        return 0
    if args.command == "reset":
        database.clear_all()
        print("Local IoT AI IDS database rows removed. Models and source files were preserved.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
