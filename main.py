#!/usr/bin/env python3
"""SOC Intelligence Suite - Main Pipeline Entry Point."""

import argparse
from typing import Any, Dict, List

from src.correlation.correlator import correlate_by_ip
from src.detection.incident_writer import write_incidents_jsonl
from src.ingestion.suricata_ingestor import ingest_suricata_eve
from src.ingestion.wazuh_ingestor import ingest_wazuh_alerts
from src.normalization.deduplicator import deduplicate_events
from src.normalization.normalizer import load_rules_mapping, normalize_all
from src.notifications.telegram_notifier import send_telegram_incidents
from src.utils.config_loader import load_config
from src.utils.logger import get_logger


def run_pipeline(config: Dict[str, Any]) -> Dict[str, Any]:
    """Execute the full SOC monitoring and correlation pipeline."""
    logger = get_logger("soc_intelligence_suite", config.get("logging", {}).get("level", "INFO"))

    wazuh_path = config["inputs"].get("wazuh_alerts")
    suricata_path = config["inputs"].get("suricata_eve")

    wazuh_raw: List[Dict[str, Any]] = ingest_wazuh_alerts(wazuh_path) if wazuh_path else []
    suricata_raw: List[Dict[str, Any]] = ingest_suricata_eve(suricata_path) if suricata_path else []

    rules_mapping = load_rules_mapping(config["normalization"].get("rules_mapping_path"))
    normalized = normalize_all(wazuh_raw, suricata_raw, rules_mapping=rules_mapping)

    dedup_window = int(config["normalization"].get("dedup_window_seconds", 60))
    unique_events, suppressed = deduplicate_events(normalized, window_seconds=dedup_window)

    corr_cfg = config["correlation"]
    incidents = correlate_by_ip(
        unique_events,
        window_seconds=int(corr_cfg.get("window_seconds", 300)),
        min_events_for_incident=int(corr_cfg.get("min_events_for_incident", 3)),
        cross_source_min_events=int(corr_cfg.get("cross_source_min_events", 2)),
    )

    output_path = config["output"]["incidents_jsonl"]
    written_path = write_incidents_jsonl(incidents, output_path)

    notif_cfg = config.get("notifications", {})
    notified = send_telegram_incidents(
        incidents,
        enabled=bool(notif_cfg.get("telegram_enabled", False)),
        min_severity=str(notif_cfg.get("min_severity", "HIGH")),
    )

    summary = {
        "wazuh_ingested": len(wazuh_raw),
        "suricata_ingested": len(suricata_raw),
        "normalized_total": len(normalized),
        "duplicates_suppressed": suppressed,
        "unique_events": len(unique_events),
        "incidents_generated": len(incidents),
        "telegram_sent": notified,
        "output_path": str(written_path),
    }
    logger.info("Pipeline finished: %s", summary)
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SOC Intelligence Suite - Wazuh & Suricata Log Correlation Pipeline"
    )
    parser.add_argument("-c", "--config", default="config/config.yaml", help="Path to YAML/JSON config file")
    parser.add_argument("--wazuh", help="Override Wazuh alerts.json input path")
    parser.add_argument("--suricata", help="Override Suricata eve.json input path")
    parser.add_argument("-o", "--output", help="Override output incidents JSONL path")
    parser.add_argument("--notify", action="store_true", help="Enable Telegram notifications for this run")
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    config = load_config(args.config)

    if args.wazuh:
        config["inputs"]["wazuh_alerts"] = args.wazuh
    if args.suricata:
        config["inputs"]["suricata_eve"] = args.suricata
    if args.output:
        config["output"]["incidents_jsonl"] = args.output
    if args.notify:
        config["notifications"]["telegram_enabled"] = True

    run_pipeline(config)


if __name__ == "__main__":
    main()
