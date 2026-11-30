"""Run a virtual temperature sensor with a local HTTP endpoint and device logs."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from math import sin
from pathlib import Path
from threading import Lock
from time import monotonic

DEVICE_ID = "virtual-temperature-01"
DEFAULT_LOG = Path(__file__).resolve().parents[1] / "data/raw/virtual-temperature-01.jsonl"


def serve(port: int, log_path: Path, *, simulate_firmware_failure: bool) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_lock = Lock()
    start = monotonic()

    def record(event_type: str, message: str) -> str:
        timestamp = datetime.now(UTC).isoformat(timespec="microseconds")
        event = {
            "timestamp": timestamp,
            "device_id": DEVICE_ID,
            "event_type": event_type,
            "message": message,
        }
        with log_lock, log_path.open("a", encoding="utf-8") as log:
            log.write(json.dumps(event) + "\n")
        return timestamp

    class SensorHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path not in {"/", "/reading"}:
                self.send_error(404)
                return
            temperature = round(23.0 + 1.2 * sin((monotonic() - start) / 10), 2)
            timestamp = record("sensor_reading", f"Temperature reading {temperature:.2f} °C")
            body = json.dumps(
                {"device_id": DEVICE_ID, "timestamp": timestamp, "temperature_c": temperature}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", port), SensorHandler) as server:
        record("heartbeat", "Virtual temperature sensor started")
        if simulate_firmware_failure:
            record("firmware_verification_failed", "Simulated firmware checksum mismatch")
        print(f"Virtual sensor: http://127.0.0.1:{server.server_port}/reading", flush=True)
        print(f"Device log: {log_path.resolve()}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="Local HTTP port (default: 8765)")
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="Device log to append to")
    parser.add_argument(
        "--simulate-firmware-failure", action="store_true", help="Emit one simulated failure at startup"
    )
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.log.suffix.lower() not in {".jsonl", ".ndjson"}:
        parser.error("--log must end in .jsonl or .ndjson")
    try:
        serve(args.port, args.log, simulate_firmware_failure=args.simulate_firmware_failure)
    except OSError as error:
        parser.exit(1, f"Could not run the virtual sensor: {error}\n")


if __name__ == "__main__":
    main()
