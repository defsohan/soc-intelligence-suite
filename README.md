# SOC Intelligence Suite — Python-Based Security Monitoring & Threat Detection

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh-00a9e0)
![NIDS](https://img.shields.io/badge/NIDS-Suricata-orange)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active%20Development-yellow)

## 1. Project Overview
**SOC Intelligence Suite** is a modular, Python-based security monitoring and event correlation pipeline built to bridge Host-based Intrusion Detection (**Wazuh `alerts.json`**) and Network-based Intrusion Detection (**Suricata `eve.json`**). It ingests raw JSONL security telemetry, normalizes events into a unified schema, suppresses duplicate alert bursts, correlates activity by source IP within a rolling 5-minute window, generates structured JSONL incidents, and supports optional Telegram alerting.

## 2. Project Objectives
- Automate multi-source ingestion of Wazuh SIEM and Suricata NIDS logs.
- Reduce analyst alert fatigue via fingerprint-based event deduplication.
- Detect multi-stage and cross-layer attacks through 5-minute IP-based correlation.
- Produce structured `.jsonl` incident artifacts compatible with SIEM, Loki/Grafana, and SOAR workflows.
- Maintain clean engineering practices: zero hardcoded secrets, environment-based configuration, sanitized sample telemetry, and automated tests.

## 3. Key Features
- **Wazuh `alerts.json` Ingestion:** Resilient JSONL parsing that skips malformed lines without crashing.
- **Suricata `eve.json` Ingestion:** Automatic filtering to extract actionable `alert` events while ignoring non-alert telemetry (`flow`, `dns`, `http`, `stats`).
- **Log Normalization & Deduplication:** Standardizes timestamps (UTC), severity tiers (`LOW` to `CRITICAL`), MITRE ATT&CK tags, and SHA-256 fingerprints with a configurable 60-second deduplication window.
- **5-Minute IP-Based Correlation:** Clusters alerts per source IP within a rolling 300-second window and escalates severity when both Wazuh and Suricata corroborate the same attacker IP.
- **JSONL Incident Generation:** Outputs structured incident records containing timelines, targeted hosts, triggered rules, MITRE mappings, and supporting events.
- **Optional Telegram Notifications:** Dispatches HTML-formatted high-severity incident alerts using environment-injected credentials.

## 4. System Architecture

```mermaid
flowchart LR
    W[Wazuh alerts.json] --> WI[Wazuh Ingestor]
    S[Suricata eve.json] --> SI[Suricata Ingestor]
    WI --> N[Normalizer & Deduplicator]
    SI --> N
    N --> C[5-Min IP Correlation Engine]
    C --> J[(incidents.jsonl)]
    C --> T[Optional Telegram Notifier]
```

See [`docs/architecture.md`](docs/architecture.md) for detailed module design and troubleshooting.

## 5. Technology Stack
- **Language:** Python 3.10+
- **Telemetry Sources:** Wazuh SIEM (`alerts.json`), Suricata NIDS (`eve.json`)
- **Configuration:** YAML (`PyYAML` with stdlib fallback), JSON, INI, `.env`
- **Notifications:** Telegram Bot API (`requests`)
- **Testing:** Python `unittest` / `pytest`

## 6. Repository Structure

```text
soc-intelligence-suite/
├── README.md
├── LICENSE
├── .gitignore
├── .env.example
├── requirements.txt
├── main.py
├── config/
│   ├── config.yaml
│   ├── rules_mapping.json
│   └── threat_intel.ini.example
├── docs/
│   ├── architecture.md
│   └── project-overview.md
├── examples/
│   ├── sample_wazuh_alerts.json
│   ├── sample_suricata_eve.json
│   └── sample_incidents.jsonl
├── src/
│   ├── ingestion/
│   │   ├── wazuh_ingestor.py
│   │   └── suricata_ingestor.py
│   ├── normalization/
│   │   ├── normalizer.py
│   │   └── deduplicator.py
│   ├── correlation/
│   │   └── correlator.py
│   ├── detection/
│   │   └── incident_writer.py
│   ├── notifications/
│   │   └── telegram_notifier.py
│   └── utils/
│       ├── config_loader.py
│       └── logger.py
└── tests/
    ├── test_ingestion.py
    ├── test_normalization.py
    ├── test_correlation.py
    └── test_end_to_end.py
```

## 7. Installation Instructions

```bash
git clone https://github.com/defsohan/soc-intelligence-suite.git
cd soc-intelligence-suite
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## 8. Configuration Guide
1. Review `config/config.yaml` to adjust log paths, deduplication window (`60s`), and correlation window (`300s`).
2. Customize severity or MITRE overrides in `config/rules_mapping.json`.
3. For optional Telegram notifications, copy `.env.example` to `.env` and populate your bot credentials locally:
   ```bash
   cp .env.example .env
   ```

## 9. How to Run the Project

Run against the included sanitized sample logs:

```bash
python3 main.py --config config/config.yaml
```

Override input/output paths on a live Linux SOC sensor:

```bash
python3 main.py \
  --wazuh /var/ossec/logs/alerts/alerts.json \
  --suricata /var/log/suricata/eve.json \
  --output output/incidents.jsonl \
  --notify
```

## 10. Sample Input Logs (Sanitized RFC 5737 IPs)

**Wazuh (`examples/sample_wazuh_alerts.json`):**
```json
{"timestamp": "2026-12-10T10:01:15.050+0000", "rule": {"level": 10, "description": "sshd: brute force trying to get access to the system.", "id": "5712", "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}, "groups": ["syslog", "sshd", "authentication_failures"]}, "agent": {"id": "000", "name": "soc-lab-manager", "ip": "10.10.20.10"}, "data": {"srcip": "203.0.113.45", "dstport": "22", "srcuser": "root"}}
```

**Suricata (`examples/sample_suricata_eve.json`):**
```json
{"timestamp": "2026-12-10T10:00:02.110000+0000", "event_type": "alert", "host": "ubuntu-sensor-01", "src_ip": "203.0.113.45", "src_port": 51422, "dest_ip": "10.10.20.10", "dest_port": 22, "proto": "TCP", "alert": {"action": "allowed", "gid": 1, "signature_id": 2001219, "rev": 20, "signature": "ET SCAN Potential SSH Scan", "category": "Attempted Information Leak", "severity": 2}}
```

## 11. Sample Output Incident (`examples/sample_incidents.jsonl`)

```json
{
  "incident_id": "INC-006D316C3D",
  "correlation_type": "cross_source_ip_correlation",
  "severity": "CRITICAL",
  "src_ip": "203.0.113.45",
  "target_hosts": [
    "soc-lab-manager",
    "ubuntu-sensor-01"
  ],
  "sources": [
    "suricata",
    "wazuh"
  ],
  "first_seen": "2026-12-10T10:00:02Z",
  "last_seen": "2026-12-10T10:01:15Z",
  "window_duration_seconds": 72.94,
  "event_count": 6,
  "unique_rules": [
    "5503",
    "5710",
    "5712",
    "5760",
    "SID:2001219",
    "SID:2003068"
  ],
  "signatures": [
    "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack",
    "ET SCAN Potential SSH Scan",
    "PAM: User login failed.",
    "sshd: Attempt to login using a non-existent user",
    "sshd: authentication failed.",
    "sshd: brute force trying to get access to the system."
  ],
  "mitre_tactics": [
    "Credential Access",
    "Lateral Movement"
  ],
  "mitre_techniques": [
    "T1021.004",
    "T1110",
    "T1110.001"
  ],
  "summary": "Correlated 6 security events from 203.0.113.45 across suricata, wazuh targeting soc-lab-manager, ubuntu-sensor-01 within 72.94s (6 unique rules).",
  "events": [
    {
      "timestamp": "2026-12-10T10:00:02Z",
      "source": "suricata",
      "agent_host": "ubuntu-sensor-01",
      "rule_id": "SID:2001219",
      "severity": "HIGH",
      "signature": "ET SCAN Potential SSH Scan"
    },
    {
      "timestamp": "2026-12-10T10:00:05Z",
      "source": "wazuh",
      "agent_host": "soc-lab-manager",
      "rule_id": "5710",
      "severity": "MEDIUM",
      "signature": "sshd: Attempt to login using a non-existent user"
    },
    {
      "timestamp": "2026-12-10T10:00:25Z",
      "source": "wazuh",
      "agent_host": "soc-lab-manager",
      "rule_id": "5503",
      "severity": "MEDIUM",
      "signature": "PAM: User login failed."
    },
    {
      "timestamp": "2026-12-10T10:00:48Z",
      "source": "wazuh",
      "agent_host": "soc-lab-manager",
      "rule_id": "5760",
      "severity": "MEDIUM",
      "signature": "sshd: authentication failed."
    },
    {
      "timestamp": "2026-12-10T10:01:05Z",
      "source": "suricata",
      "agent_host": "ubuntu-sensor-01",
      "rule_id": "SID:2003068",
      "severity": "HIGH",
      "signature": "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack"
    },
    {
      "timestamp": "2026-12-10T10:01:15Z",
      "source": "wazuh",
      "agent_host": "soc-lab-manager",
      "rule_id": "5712",
      "severity": "HIGH",
      "signature": "sshd: brute force trying to get access to the system."
    }
  ]
}
```

## 12. Testing Instructions

```bash
python3 -m unittest discover -s tests -v
# or
pytest -v
```

## 13. Screenshots (Placeholders)
- `docs/screenshots/pipeline-execution.png` — *CLI execution & correlation summary*
- `docs/screenshots/grafana-dashboard.png` — *Grafana SOC observability & incident view*
- `docs/screenshots/telegram-alert.png` — *Sample Telegram incident notification*

## 14. Current Implementation Status
- **Implemented:** Wazuh `alerts.json` ingestion, Suricata `eve.json` alert filtering, event normalization, fingerprint deduplication, 5-minute IP sliding-window correlation, JSONL incident output, optional Telegram alerting, and unit/end-to-end test suite.
- **Partially Implemented:** Threat intelligence configuration template (`config/threat_intel.ini.example`).
- **Planned:** Real-time file tailing daemon mode, automated AbuseIPDB/VirusTotal enrichment inside the correlation pipeline, SQLite state persistence across restarts, and Wazuh Active Response SOAR hooks.

## 15. Known Limitations
- Batch file processing only (does not yet continuously tail rotating log files in daemon mode).
- In-memory deduplication and correlation state (not persisted across separate runs).
- Correlation is currently keyed strictly on `src_ip` (host-only events without an external source IP are skipped during IP correlation).

## 16. Future Development Roadmap
1. Add continuous tailing/streaming mode with file inode tracking for log rotation.
2. Integrate AbuseIPDB & VirusTotal enrichment with SQLite caching into the core pipeline.
3. Add interactive Telegram SOAR actions (`Block IP` / `Whitelist IP`) via Wazuh REST API.
4. Ship JSONL incidents into Loki + Grafana dashboards for real-time triage.

## 17. Disclaimer & Authorized-Use Statement
This project is developed strictly for **educational, lab-based SOC monitoring, and authorized defensive security operations**. Sample logs contain exclusively synthetic hostnames and RFC 5737 documentation IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Never deploy monitoring or active-response tools on systems without explicit authorization.
