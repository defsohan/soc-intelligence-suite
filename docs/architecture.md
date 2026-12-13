# System Architecture — SOC Intelligence Suite

## 1. Architectural Overview
SOC Intelligence Suite is a modular Python security automation pipeline designed to ingest heterogeneous SIEM and NIDS telemetry (**Wazuh `alerts.json`** and **Suricata `eve.json`**), normalize records into a common schema, suppress noisy duplicate events, correlate attacker behavior by source IP within a rolling 5-minute window, and export structured JSONL incidents with optional Telegram alerting.

## 2. Data Flow Diagram

```mermaid
flowchart LR
    W[Wazuh alerts.json] --> ING1[src/ingestion/wazuh_ingestor.py]
    S[Suricata eve.json] --> ING2[src/ingestion/suricata_ingestor.py]

    ING1 --> NORM[src/normalization/normalizer.py]
    ING2 --> NORM

    MAP[config/rules_mapping.json] -.-> NORM
    NORM --> DEDUP[src/normalization/deduplicator.py]
    DEDUP --> CORR[src/correlation/correlator.py<br/>5-Minute IP Window]

    CORR --> OUT[src/detection/incident_writer.py]
    OUT --> JSONL[(output/incidents.jsonl)]

    CORR --> TG[src/notifications/telegram_notifier.py<br/>Optional]
    ENV[.env / Secrets] -.-> TG
```

## 3. Module Descriptions

| Module | Responsibility |
| :--- | :--- |
| `main.py` | CLI entry point, argument parsing, and end-to-end pipeline orchestration |
| `src/ingestion/wazuh_ingestor.py` | Streams newline-delimited Wazuh JSON alerts with resilient error handling for malformed lines |
| `src/ingestion/suricata_ingestor.py` | Parses Suricata `eve.json` and filters to actionable `alert` events (ignoring `flow`, `dns`, `http`, `stats`) |
| `src/normalization/normalizer.py` | Maps vendor-specific fields into a unified event dictionary with UTC timestamps, normalized severity, MITRE ATT&CK metadata, and SHA-256 fingerprints |
| `src/normalization/deduplicator.py` | Suppresses identical event fingerprints occurring within the configured deduplication window (default: 60s) |
| `src/correlation/correlator.py` | Groups events by `src_ip` across a 300-second window; escalates severity when both Wazuh (HIDS) and Suricata (NIDS) corroborate the same source IP |
| `src/detection/incident_writer.py` | Exports correlated incidents as newline-delimited JSON (`.jsonl`) ready for SIEM/Loki ingestion |
| `src/notifications/telegram_notifier.py` | Optional Telegram Bot API integration reading credentials exclusively from environment variables |
| `src/utils/config_loader.py` | Loads YAML/JSON/INI configurations and `.env` overrides |

## 4. Troubleshooting Guide
- **FileNotFoundError on sample logs:** Run `python3 main.py` from the repository root (`soc-intelligence-suite/`), or pass explicit `--wazuh` and `--suricata` paths.
- **No incidents generated:** Verify events share a non-empty `src_ip` within `correlation.window_seconds` (300s) and meet `min_events_for_incident` (3) or `cross_source_min_events` (2).
- **Telegram alerts not sending:** Confirm `TELEGRAM_ENABLED=true`, valid `TELEGRAM_BOT_TOKEN`, and numeric `TELEGRAM_CHAT_ID` in `.env`, or pass `--notify`.
