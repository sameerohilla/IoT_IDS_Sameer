# IoT AI IDS

IoT AI IDS is a local, IoT-first intrusion detection and incident investigation platform. The MVP ingests network-flow CSV data, normalizes it into a stable event schema, combines behavioral rules with Random Forest and Isolation Forest detection, creates explainable alerts, correlates incidents, calculates a 0-100 risk score, and records analyst-approved response simulations.

The current version is a research and demonstration system. It does not modify firewalls, devices, or external services.

## Current capabilities

- CSV/TSV connector with a source-independent connector contract
- Normalized IoT network-event schema
- DuckDB event, asset, alert, incident, action, and model-run storage
- YAML behavioral rules
- Random Forest binary attack classification
- Optional attack-category classification when training data supports it
- Isolation Forest anomaly detection trained on benign traffic
- Explainable fused risk score
- Five-minute asset-centric incident correlation
- Simulated, approval-gated response playbooks
- Streamlit SOC dashboard with overview, queues, investigation, assets, replay, model health, and audit log
- Deterministic vending-machine-centered sample traffic
- Unit and end-to-end tests

## Quick start on Windows

From this folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\setup.ps1
.\scripts\run_dashboard.ps1
```

The setup script creates `.venv`, installs the package, generates sample telemetry, trains the baseline models, and builds the initial database.

Manual equivalent:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m iot_ai_ids.cli demo
.\.venv\Scripts\python.exe -m streamlit run app\dashboard.py
```

## Command line

```powershell
# Initialize database tables
python -m iot_ai_ids.cli init

# Generate deterministic sample data
python -m iot_ai_ids.cli sample

# Run the complete demo, including model training
python -m iot_ai_ids.cli demo

# Process another network CSV
python -m iot_ai_ids.cli run data\raw\my_flows.csv --retrain

# Inspect stored counts
python -m iot_ai_ids.cli status

# Delete database rows while preserving source files and models
python -m iot_ai_ids.cli reset
```

## Risk formula

```text
risk = 100 * (
    0.45 * attack_probability
  + 0.30 * normalized_anomaly_score
  + 0.25 * rule_severity_score
)
```

All three inputs are clamped to `[0, 1]`. The dashboard retains the detector evidence instead of displaying an unexplained score.

## Dataset integration

The built-in dataset exists to exercise the software only. For final experiments, place the selected TON_IoT processed network CSV in `data/raw/`, inspect its columns, add aliases in `src/iot_ai_ids/normalization.py` if required, and run the pipeline with `--retrain`.

Never include `label` or `attack_type` in the feature set. Prefer the dataset's official train/test partition for final reported metrics.

## Local Juice Shop lab

1. Run [OWASP Juice Shop](https://github.com/juice-shop/juice-shop#docker-container) on `127.0.0.1:3000`.
2. In Wireshark, select **Adapter for loopback traffic capture** and apply the capture filter `tcp port 3000 and host 127.0.0.1`. Browse a few pages, stop the capture, and save it as `tmp/juice-shop.pcapng`.
3. Convert the capture to a flow CSV. The script uses TShark from Wireshark and exports timestamps, ports, packet counts, and directional IP byte totals.

   ```powershell
   .\.venv\Scripts\python.exe scripts\juice_shop_flows.py tmp\juice-shop.pcapng tmp\juice-shop.csv
   ```

4. Import the CSV from **Data ingestion** with **Retrain network models** unchecked. Check **Event Explorer** for the captured connections and **Alert Queue** for any alerts. Importing replaces the network alerts and incidents and clears their response entries.

## IoT device logs

Export device events as UTF-8 JSON Lines (`.jsonl` or `.ndjson`), with one JSON object per line. Each record needs `timestamp` with a timezone, `device_id`, and `event_type`. Optional string fields are `record_id`, `src_ip`, and `message`. Use the same `device_id` across exports and leave credentials out of `message`.

```json
{"timestamp":"2026-10-06T09:00:05Z","device_id":"sensor-01","event_type":"heartbeat","message":"Sensor ready"}
```

In the dashboard, use **Data ingestion → Import network flows or device logs** and select `data/samples/iot_device_logs.jsonl` to try six sample records. Open **Event Explorer → Source → Device logs** for the records and **Incident Queue** for the findings. The device rules flag three or more `login_failed` events per device in a five-minute clock window and any `firmware_verification_failed` event. A heartbeat is visible in Event Explorer.

The same importer is available from PowerShell:

```powershell
.\.venv\Scripts\python.exe -m iot_ai_ids.cli run data\samples\iot_device_logs.jsonl
```

Device log imports use rules and combine records across exports. Map a device's own event names to the names above to enable those rules. The importer keeps the listed fields and identifies repeated records by device, timestamp, and record ID when supplied, or by their field values otherwise.

### Virtual temperature sensor

Run a sensor on your PC to generate device logs without physical hardware:

```powershell
.\.venv\Scripts\python.exe .\scripts\virtual_iot_sensor.py --simulate-firmware-failure
```

Open [the sensor reading](http://127.0.0.1:8765/reading) and refresh for another reading. Each request appends a log event to `data/raw/virtual-temperature-01.jsonl`. The optional flag writes one simulated firmware checksum failure at startup so you can verify the IDS rule.

In the IDS dashboard, open **Data ingestion** and import that file. In **Event Explorer**, select **Device logs** and `virtual-temperature-01`. Search for the same device in **Incident Queue** to see the firmware finding. Import the file again to include any newer readings.

### Virtual vending machine

Start the localhost vending simulator in PowerShell.

```powershell
.\.venv\Scripts\python.exe .\scripts\virtual_vending_machine.py
```

Open the [catalogue](http://127.0.0.1:8766/) to see the mock items, prices, and stock. In a second PowerShell window, run the simulator's access-control checks.

```powershell
curl.exe -i -X POST http://127.0.0.1:8766/config/prices
curl.exe -i -X POST http://127.0.0.1:8766/purchase
```

The simulator returns `403 Forbidden` for the guest configuration request and `402 Payment Required` for the purchase. Reload the catalogue to confirm the prices and stock. Import `data/raw/virtual-vending-01.jsonl` through **Data ingestion**, then search **Incident Queue** for `virtual-vending-01` and open **Evidence**. The configuration denial triggers **Unauthorized configuration attempt** and both denials appear in **Event Explorer**.

## Safety boundary

- Response execution is always marked `simulated`.
- No credentials are stored by the current application.
- Active device scanning is not implemented.
- Future physical-device work should begin with passive monitoring and vendor-approved interfaces in an isolated lab.
- Payment payloads and cardholder data must never be collected from vending equipment.

See `docs/architecture.md` and `docs/security-boundaries.md` for extension guidance.

