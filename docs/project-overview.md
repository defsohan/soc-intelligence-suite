# Project Overview — SOC Intelligence Suite

**Author:** Sohan Sardar (`defsohan`)  
**Domain:** Security Operations Center (SOC) Automation & Threat Detection  

## Background
Modern SOC environments generate high volumes of fragmented alerts across Host-based Intrusion Detection Systems (Wazuh) and Network-based Intrusion Detection Systems (Suricata). Investigating raw logs in isolation leads to alert fatigue and missed multi-stage attacks.

## What This Project Demonstrates
1. **Multi-Source Log Ingestion:** Parsing real-world JSONL schemas from Wazuh SIEM and Suricata NIDS.
2. **Schema Normalization & Noise Reduction:** Standardizing timestamps, severities, and MITRE ATT&CK tags while deduplicating repetitive bursts.
3. **Time-Window Correlation:** Identifying correlated host + network activity from the same source IP within a 5-minute sliding window.
4. **Actionable Incident Generation:** Exporting structured `.jsonl` incidents suitable for downstream SOAR playbooks, Loki/Grafana dashboards, or case management tools.
5. **Security Hygiene & Testing:** Zero hardcoded secrets, sanitized RFC 5737 sample telemetry, and automated unit/integration test coverage.
