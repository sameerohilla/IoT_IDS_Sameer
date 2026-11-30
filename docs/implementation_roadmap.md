# Implementation roadmap

## Phase 1 - Local vertical slice

Status: implemented foundation.

- Deterministic sample data
- Normalization and event persistence
- Rule and ML detection
- Risk score and incident correlation
- Dashboard investigation workflow
- Simulated response audit log

## Phase 2 - Research dataset

- Download the approved TON_IoT processed network train/test files.
- Record dataset version, citation, license, and checksums.
- Add a dataset-specific mapping without changing detector interfaces.
- Perform leakage, missing-value, imbalance, and temporal-overlap checks.
- Tune thresholds only on training/validation data.
- Freeze the final test set until reporting.

## Phase 3 - Live isolated lab

- Simulate IoT devices and vending telemetry.
- Deploy a Suricata sensor on a mirrored or gateway interface.
- Add EVE JSON streaming and connector-health monitoring.
- Measure ingestion delay, detection delay, event loss, and throughput.

## Phase 4 - Approved physical-device pilot

- Begin with passive collection.
- Add vendor-approved authenticated health checks.
- Keep payment components segmented and excluded.
- Validate each device-specific scan profile on a spare unit.

## Phase 5 - Guarded AI assistance

- Generate evidence-grounded incident summaries.
- Rank approved playbooks.
- Require analyst confirmation.
- Execute only allowlisted, reversible controls through supported interfaces.
- Verify resulting device/network state and preserve a full audit record.