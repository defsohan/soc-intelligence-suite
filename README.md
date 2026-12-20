<div align="center">

# SOC Intelligence Suite

**Modular Python Pipeline for Cross-Layer Threat Correlation (Wazuh SIEM + Suricata NIDS)**

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-0D1117?style=for-the-badge&logo=python&logoColor=38BDF8" />
  <img src="https://img.shields.io/badge/SIEM-Wazuh-0D1117?style=for-the-badge&color=38BDF8&labelColor=111827" />
  <img src="https://img.shields.io/badge/NIDS-Suricata-0D1117?style=for-the-badge&color=F97316&labelColor=111827" />
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK-0D1117?style=for-the-badge&color=A855F7&labelColor=111827" />
  <img src="https://img.shields.io/badge/License-MIT-0D1117?style=for-the-badge&color=22C55E&labelColor=111827" />
</p>

<p align="center">
  <a href="#architecture">Architecture</a> •
  <a href="#correlation--severity-logic">Correlation Logic</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#walkthrough-cross-layer-ssh-brute-force">Sample Incident</a> •
  <a href="#status--roadmap">Status & Roadmap</a>
</p>

</div>

---

## Why This Exists

In a typical SOC environment, **host telemetry (Wazuh)** and **network telemetry (Suricata)** fire independently. A single attacker scanning SSH and launching a brute-force campaign can trigger dozens of disconnected alerts across both tools—causing alert fatigue and hiding the full attack timeline.

**SOC Intelligence Suite** bridges that gap. It ingests raw JSONL logs from both Wazuh (`alerts.json`) and Suricata (`eve.json`), normalizes them into a unified schema, suppresses duplicate alert bursts, correlates activity by source IP over a rolling 5-minute window, and outputs structured `.jsonl` incidents ready for SIEM ingestion, Loki/Grafana dashboards, or Telegram alerting.

---

## Architecture

```mermaid
flowchart LR
    subgraph Telemetry["Telemetry Sources"]
        W["Wazuh<br/>alerts.json"]
        S["Suricata<br/>eve.json"]
    end

    subgraph Pipeline["SOC Intelligence Suite Pipeline"]
        WI["Wazuh Ingestor<br/>(Fault-Tolerant JSONL)"]
        SI["Suricata Ingestor<br/>(Alert-Only Filter)"]
        N["Normalizer & Deduplicator<br/>(UTC • MITRE • SHA-256 / 60s)"]
        C["Correlation Engine<br/>(Rolling 300s IP Window)"]
    end

    subgraph Output["Incident Output & Alerting"]
        J[("incidents.jsonl<br/>SIEM / Loki Ready")]
        T["Telegram Notifier<br/>(Optional HTML Alerts)"]
    end

    W --> WI --> N
    S --> SI --> N
    N --> C
    C --> J
    C --> T
```

> Deep-dive module specifications and troubleshooting notes are documented in [`docs/architecture.md`](docs/architecture.md) and [`docs/project-overview.md`](docs/project-overview.md).

---

## Correlation & Severity Logic

| Stage | Behavior | Operational Benefit |
| :--- | :--- | :--- |
| **Resilient Ingestion** | Streams JSONL line-by-line; skips malformed records safely; filters Suricata `eve.json` to actionable `alert` events only (drops `flow`, `dns`, `http`, `stats`). | Prevents pipeline crashes on noisy production logs and cuts non-actionable noise. |
| **Normalization** | Standardizes timestamps to UTC, maps severity tiers (`LOW` → `CRITICAL`), extracts MITRE ATT&CK tactics/techniques, and computes a SHA-256 event fingerprint. | Creates one consistent schema across HIDS and NIDS tools. |
| **Deduplication** | Suppresses identical event fingerprints within a configurable **60-second** window. | Eliminates repetitive alert floods during brute-force or scan bursts. |
| **Cross-Source Correlation** | Clusters alerts by `src_ip` across a rolling **300-second (5-minute)** window and **escalates severity** when both Wazuh and Suricata corroborate the same IP. | Converts fragmented low/medium alerts into high-confidence, multi-stage incidents. |
| **Structured Output** | Writes machine-readable `.jsonl` incidents with timelines, targeted hosts, unique rules, MITRE mappings, and optional HTML Telegram notifications. | Drops directly into Grafana/Loki, Elastic, or downstream SOAR workflows. |

---

## Quick Start

### 1. Clone & Set Up Environment

```bash
git clone [https://github.com/defsohan/soc-intelligence-suite.git](https://github.com/defsohan/soc-intelligence-suite.git)
cd soc-intelligence-suite
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Run on Included Sanitized Samples

Test the full pipeline immediately without needing a live SIEM sensor:

```bash
python3 main.py --config config/config.yaml
```

### 3. Run on Live Linux SOC Sensor Logs

```bash
python3 main.py \
  --wazuh /var/ossec/logs/alerts/alerts.json \
  --suricata /var/log/suricata/eve.json \
  --output output/incidents.jsonl \
  --notify
```

### CLI Arguments Reference

| Argument | Description | Default / Example |
| :--- | :--- | :--- |
| `--config` | Path to main YAML pipeline configuration | `config/config.yaml` |
| `--wazuh` | Override Wazuh `alerts.json` input path | `/var/ossec/logs/alerts/alerts.json` |
| `--suricata` | Override Suricata `eve.json` input path | `/var/log/suricata/eve.json` |
| `--output` | Override destination path for generated incidents | `output/incidents.jsonl` |
| `--notify` | Enable optional HTML Telegram alert delivery | Disabled by default |

### Configuration & Secrets Hygiene

- **`config/config.yaml`** — Tune log paths, deduplication window (`60s`), and correlation window (`300s`).
- **`config/rules_mapping.json`** — Override default rule severities and MITRE ATT&CK technique mappings.
- **`.env` (Local Only)** — Never commit credentials. Copy the template to enable Telegram alerts:
  ```bash
  cp .env.example .env
  ```

---

## Walkthrough: Cross-Layer SSH Brute-Force

In the included sample dataset (using sanitized RFC 5737 IPs), a simulated attacker (`203.0.113.45`) performs SSH reconnaissance followed by credential brute-forcing against `soc-lab-manager` (`10.10.20.10`):

1. **`10:00:02Z` (Suricata `SID:2001219`)** — `ET SCAN Potential SSH Scan` detected on `ubuntu-sensor-01`.
2. **`10:00:05Z – 10:00:48Z` (Wazuh `5710`, `5503`, `5760`)** — Invalid user probe, PAM failure, and SSH authentication failures logged on `soc-lab-manager`.
3. **`10:01:05Z` (Suricata `SID:2003068`)** — `ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack`.
4. **`10:01:15Z` (Wazuh `5712`)** — `sshd: brute force trying to get access to the system.`

Instead of paging an analyst 6 separate times, the engine correlates all 6 events within **72.94 seconds** across both sensors into **1 `CRITICAL` incident (`INC-006D316C3D`)** mapped to `T1110`, `T1110.001`, and `T1021.004`.

<details>
<summary><b>View Sample Input Telemetry (Wazuh & Suricata JSON)</b></summary>

**Wazuh (`examples/sample_wazuh_alerts.json`):**
```json
{
  "timestamp": "2026-12-10T10:01:15.050+0000",
  "rule": {
    "level": 10,
    "description": "sshd: brute force trying to get access to the system.",
    "id": "5712",
    "mitre": {
      "id": ["T1110"],
      "tactic": ["Credential Access"]
    },
    "groups": ["syslog", "sshd", "authentication_failures"]
  },
  "agent": {
    "id": "000",
    "name": "soc-lab-manager",
    "ip": "10.10.20.10"
  },
  "data": {
    "srcip": "203.0.113.45",
    "dstport": "22",
    "srcuser": "root"
  }
}
```

**Suricata (`examples/sample_suricata_eve.json`):**
```json
{
  "timestamp": "2026-12-10T10:00:02.110000+0000",
  "event_type": "alert",
  "host": "ubuntu-sensor-01",
  "src_ip": "203.0.113.45",
  "src_port": 51422,
  "dest_ip": "10.10.20.10",
  "dest_port": 22,
  "proto": "TCP",
  "alert": {
    "action": "allowed",
    "gid": 1,
    "signature_id": 2001219,
    "rev": 20,
    "signature": "ET SCAN Potential SSH Scan",
    "category": "Attempted Information Leak",
    "severity": 2
  }
}
```

</details>

<details>
<summary><b>View Generated Correlated Incident (<code>examples/sample_incidents.jsonl</code>)</b></summary>

```json
{
  "incident_id": "INC-006D316C3D",
  "correlation_type": "cross_source_ip_correlation",
  "severity": "CRITICAL",
  "src_ip": "203.0.113.45",
  "target_hosts": ["soc-lab-manager", "ubuntu-sensor-01"],
  "sources": ["suricata", "wazuh"],
  "first_seen": "2026-12-10T10:00:02Z",
  "last_seen": "2026-12-10T10:01:15Z",
  "window_duration_seconds": 72.94,
  "event_count": 6,
  "unique_rules": ["5503", "5710", "5712", "5760", "SID:2001219", "SID:2003068"],
  "signatures": [
    "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack",
    "ET SCAN Potential SSH Scan",
    "PAM: User login failed.",
    "sshd: Attempt to login using a non-existent user",
    "sshd: authentication failed.",
    "sshd: brute force trying to get access to the system."
  ],
  "mitre_tactics": ["Credential Access", "Lateral Movement"],
  "mitre_techniques": ["T1021.004", "T1110", "T1110.001"],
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

</details>

---

## Repository Structure

```text
soc-intelligence-suite/
├── main.py                        # CLI entry point & pipeline orchestration
├── config/
│   ├── config.yaml                # Ingestion paths & correlation window settings
│   ├── rules_mapping.json         # Severity & MITRE ATT&CK enrichment overrides
│   └── threat_intel.ini.example   # Template for future Threat Intel API integration
├── src/
│   ├── ingestion/                 # Wazuh & Suricata JSONL parsers
│   ├── normalization/             # Schema standardization & 60s SHA-256 deduplicator
│   ├── correlation/               # Rolling 5-minute IP correlation engine
│   ├── detection/                 # Structured JSONL incident writer
│   ├── notifications/             # Optional Telegram HTML alert dispatcher
│   └── utils/                     # Config loader & structured logging
├── examples/                      # Sanitized RFC 5737 sample logs & incident output
├── tests/                         # Unit & end-to-end test suite
└── docs/                          # Architecture specs & project overview
```

---

## Testing

The repository includes unit tests for ingestion, normalization, and correlation, alongside an end-to-end pipeline test:

```bash
python3 -m unittest discover -s tests -v
# or
pytest -v
```

---

## Status & Roadmap

### Current Engineering Status

| Component | Status | Notes |
| :--- | :---: | :--- |
| Wazuh `alerts.json` & Suricata `eve.json` Ingestion | Implemented | Fault-tolerant JSONL parsing & Suricata alert filtering |
| Normalization & 60s Fingerprint Deduplication | Implemented | UTC timestamps, MITRE tags, SHA-256 hashing |
| 5-Minute Cross-Source IP Correlation | Implemented | Auto-escalates severity on HIDS + NIDS corroboration |
| JSONL Incident Writer & Optional Telegram Alerts | Implemented | Environment-injected credentials via `.env` |
| Unit & End-to-End Test Suite | Implemented | Compatible with `unittest` and `pytest` |
| Threat Intelligence Integration | Planned | Config scaffold (`config/threat_intel.ini.example`) ready |
| Daemon / Live File Tailing Mode | Planned | Currently batch file processing only |

### Known Limitations (Current Release)
- **Batch Execution Only:** Processes log files per run; continuous tailing with inode-aware log rotation tracking is planned.
- **In-Memory State:** Deduplication and correlation windows do not persist across separate invocations yet.
- **IP-Keyed Correlation:** Correlation currently pivots strictly on `src_ip`; host-only events lacking an external source IP are not grouped in IP correlation.

### Next Milestones
- [ ] Continuous streaming/tailing daemon mode with log-rotation inode tracking.
- [ ] Automated AbuseIPDB & VirusTotal enrichment with SQLite TTL caching inside the pipeline.
- [ ] Interactive Telegram SOAR actions (`Block IP` / `Whitelist IP`) via Wazuh REST API.
- [ ] Native Promtail/Loki shipping config & Grafana incident dashboard JSON.

<!--
Uncomment once screenshots are added to docs/screenshots/:
## Visual Preview
| CLI Correlation Summary | Grafana Incident View | Telegram Alert |
| :---: | :---: | :---: |
| ![CLI](docs/screenshots/pipeline-execution.png) | ![Grafana](docs/screenshots/grafana-dashboard.png) | ![Telegram](docs/screenshots/telegram-alert.png) |
-->

---

## Authorized Use & OPSEC Notice

Developed strictly for **defensive security engineering, SOC lab research, and authorized monitoring environments**. All sample telemetry in `examples/` uses synthetic hostnames and RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Never deploy monitoring or active-response tooling on infrastructure without explicit written authorization.

Licensed under the [MIT License](LICENSE).
