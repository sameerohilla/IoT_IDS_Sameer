"""Run a local vending machine simulation with access-control logs."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock

HOST = "127.0.0.1"
PORT = 8766
DEVICE_ID = "virtual-vending-01"
DEFAULT_LOG = Path(__file__).resolve().parents[1] / "data/raw/virtual-vending-01.jsonl"
ITEMS = (
    {"slot": "A1", "name": "Water", "price_inr": 20, "stock": 6},
    {"slot": "A2", "name": "Juice", "price_inr": 35, "stock": 4},
    {"slot": "B1", "name": "Crackers", "price_inr": 25, "stock": 5},
)


def serve(log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_lock = Lock()

    def record(event_type: str, message: str, *, src_ip: str | None = None) -> None:
        event = {
            "timestamp": datetime.now(UTC).isoformat(timespec="microseconds"),
            "device_id": DEVICE_ID,
            "event_type": event_type,
            "message": message,
        }
        if src_ip:
            event["src_ip"] = src_ip
        with log_lock, log_path.open("a", encoding="utf-8") as log:
            log.write(json.dumps(event) + "\n")

    class VendingHandler(BaseHTTPRequestHandler):
        def respond(self, status: HTTPStatus, payload: dict[str, object]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path != "/":
                self.respond(HTTPStatus.NOT_FOUND, {"error": "Unknown route"})
                return
            record("catalog_viewed", "Customer viewed the vending catalogue", src_ip=self.client_address[0])
            self.respond(HTTPStatus.OK, {"device_id": DEVICE_ID, "items": ITEMS})

        def do_POST(self) -> None:
            if self.path == "/config/prices":
                record(
                    "configuration_change_denied",
                    "Rejected a request to change prices. Operator authorization is required.",
                    src_ip=self.client_address[0],
                )
                self.respond(HTTPStatus.FORBIDDEN, {"error": "Operator authorization required"})
            elif self.path == "/purchase":
                record(
                    "purchase_denied",
                    "Rejected a purchase without verified payment. Nothing was dispensed.",
                    src_ip=self.client_address[0],
                )
                self.respond(HTTPStatus.PAYMENT_REQUIRED, {"error": "Verified payment required"})
            else:
                self.respond(HTTPStatus.NOT_FOUND, {"error": "Unknown route"})

    with ThreadingHTTPServer((HOST, PORT), VendingHandler) as server:
        record("heartbeat", "Virtual vending machine started")
        print(f"Virtual vending machine at http://{HOST}:{PORT}/", flush=True)
        print(f"Device log at {log_path.resolve()}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="Device log to append to")
    args = parser.parse_args()
    if args.log.suffix.lower() not in {".jsonl", ".ndjson"}:
        parser.error("--log must end in .jsonl or .ndjson")
    try:
        serve(args.log)
    except OSError as error:
        parser.exit(1, f"Could not run the virtual vending machine: {error}\n")


if __name__ == "__main__":
    main()
