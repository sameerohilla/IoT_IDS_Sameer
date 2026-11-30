"""Convert a local Juice Shop packet capture into an IoT IDS flow CSV."""

from __future__ import annotations

import argparse
import shutil
import subprocess
from io import StringIO
from pathlib import Path

import pandas as pd

LOOPBACK = "127.0.0.1"
WINDOWS_TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")
PACKET_FIELDS = (
    "tcp.stream",
    "frame.time_epoch",
    "tcp.srcport",
    "tcp.dstport",
    "ip.len",
)


def convert_capture(capture: Path, output: Path, *, port: int, tshark: str) -> int:
    command = [
        tshark,
        "-n",
        "-r",
        str(capture),
        "-Y",
        f"ip.src == {LOOPBACK} && ip.dst == {LOOPBACK} && tcp.port == {port}",
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "occurrence=f",
    ]
    for field in PACKET_FIELDS:
        command.extend(("-e", field))

    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"TShark exited with code {result.returncode}")

    packets = pd.read_csv(StringIO(result.stdout), sep="\t").dropna(subset=list(PACKET_FIELDS))
    if packets.empty:
        raise ValueError(f"No IPv4 loopback TCP traffic for port {port} in {capture}")

    toward_server = packets["tcp.dstport"].eq(port)
    packets["client_port"] = packets["tcp.srcport"].where(toward_server, packets["tcp.dstport"])
    packets["bytes_out"] = packets["ip.len"].where(toward_server, 0)
    packets["bytes_in"] = packets["ip.len"].where(~toward_server, 0)
    flows = packets.groupby("tcp.stream", sort=False).agg(
        start=("frame.time_epoch", "min"),
        end=("frame.time_epoch", "max"),
        src_port=("client_port", "first"),
        packets=("ip.len", "size"),
        bytes_out=("bytes_out", "sum"),
        bytes_in=("bytes_in", "sum"),
    )
    start = flows.pop("start")
    flows["timestamp"] = pd.to_datetime(start, unit="s", utc=True)
    flows["duration"] = flows.pop("end").sub(start)
    flows["device_id"] = "juice-shop-lab"
    flows["src_ip"] = LOOPBACK
    flows["dst_ip"] = LOOPBACK
    flows["dst_port"] = port
    flows["protocol"] = "TCP"
    flows["service"] = "http"
    flows.index.name = "raw_record_id"

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="") as file:
        flows.to_csv(file)
    return len(flows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Wireshark .pcap or .pcapng recording")
    parser.add_argument("output", type=Path, help="New IDS CSV file to create")
    parser.add_argument("--port", type=int, default=3000, help="Juice Shop port (default: 3000)")
    default_tshark = str(WINDOWS_TSHARK) if WINDOWS_TSHARK.is_file() else shutil.which("tshark")
    parser.add_argument("--tshark", default=default_tshark, help="Path to the TShark executable")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not args.tshark:
        parser.error("TShark was not found. Install Wireshark with TShark or provide --tshark.")
    try:
        count = convert_capture(args.capture, args.output, port=args.port, tshark=args.tshark)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not export flows: {error}\n")
    print(f"Wrote {count} TCP flows to {args.output}")


if __name__ == "__main__":
    main()
