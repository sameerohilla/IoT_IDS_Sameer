# Normalized event data dictionary

| Field | Meaning |
|---|---|
| `event_id` | Stable IoT AI IDS identifier for the normalized record |
| `timestamp` | Time the source event occurred |
| `ingested_at` | Time IoT AI IDS normalized the record |
| `source_name` | Dataset, sensor, or connector name |
| `asset_id` | Stable asset identity independent of IP address |
| `device_id` | Human-readable device or host name |
| `src_ip`, `src_port` | Source network endpoint |
| `dst_ip`, `dst_port` | Destination network endpoint |
| `protocol`, `service` | Network and application protocol context |
| `event_type` | Normalized category, initially `network_flow` |
| `duration` | Flow duration in seconds when supplied |
| `packets` | Observed packet count |
| `bytes_in`, `bytes_out` | Directional byte counts from the device perspective |
| `connection_state` | Source-specific normalized connection outcome |
| `raw_record_id` | Original row or flow identifier |
| `collection_mode` | `dataset`, `replay`, `passive`, `device_log`, `authenticated`, or future `active` |
| `ground_truth_label` | Evaluation-only `benign`, `attack`, or `unknown` |
| `ground_truth_attack_type` | Evaluation-only attack category |
| `raw_json` | Original record retained for traceability |

Ground-truth fields are forbidden model features. They exist only for training and evaluation.

