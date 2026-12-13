"""Normalize Wazuh and Suricata alerts into a unified security event schema."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def parse_timestamp(ts_str: Optional[str]) -> datetime:
    """Parse ISO-8601 timestamps from Wazuh/Suricata into timezone-aware UTC datetimes."""
    if not ts_str:
        return datetime.now(timezone.utc)
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    if len(cleaned) >= 5 and cleaned[-5] in ("+", "-") and cleaned[-3] != ":":
        cleaned = cleaned[:-2] + ":" + cleaned[-2:]
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def load_rules_mapping(mapping_path: Optional[str] = None) -> Dict[str, Any]:
    """Load optional JSON severity/MITRE rule mapping."""
    if not mapping_path:
        return {}
    path = Path(mapping_path)
    if not path.is_file():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _wazuh_level_to_severity(level: int) -> str:
    if level >= 12:
        return "CRITICAL"
    if level >= 9:
        return "HIGH"
    if level >= 5:
        return "MEDIUM"
    return "LOW"


def _suricata_priority_to_severity(priority: int) -> str:
    if priority <= 1:
        return "HIGH"
    if priority == 2:
        return "MEDIUM"
    return "LOW"


def _compute_fingerprint(event: Dict[str, Any]) -> str:
    key_material = "|".join(
        [
            str(event.get("source", "")),
            str(event.get("agent_host", "")),
            str(event.get("src_ip", "")),
            str(event.get("dest_ip", "")),
            str(event.get("rule_id", "")),
            str(event.get("signature", "")),
        ]
    )
    return hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:16]


def normalize_wazuh_alert(
    raw: Dict[str, Any],
    rules_mapping: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Convert a raw Wazuh alerts.json record into the unified event format."""
    rule = raw.get("rule", {}) or {}
    agent = raw.get("agent", {}) or {}
    data = raw.get("data", {}) or {}
    mitre = rule.get("mitre", {}) or {}

    rule_id = str(rule.get("id", "unknown"))
    rule_level = int(rule.get("level", 0) or 0)
    severity = _wazuh_level_to_severity(rule_level)

    src_ip = data.get("srcip") or data.get("src_ip") or raw.get("srcip") or "unknown"
    dest_ip = data.get("dstip") or data.get("dest_ip") or agent.get("ip") or "unknown"
    dest_port = data.get("dstport") or data.get("dest_port")

    mitre_ids = mitre.get("id", [])
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]
    mitre_tactics = mitre.get("tactic", [])
    if isinstance(mitre_tactics, str):
        mitre_tactics = [mitre_tactics]

    if rules_mapping and rule_id in rules_mapping.get("wazuh_overrides", {}):
        override = rules_mapping["wazuh_overrides"][rule_id]
        severity = override.get("severity", severity)

    dt = parse_timestamp(raw.get("timestamp"))
    normalized: Dict[str, Any] = {
        "timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "timestamp_epoch": dt.timestamp(),
        "source": "wazuh",
        "agent_host": str(agent.get("name", "unknown")),
        "src_ip": str(src_ip),
        "dest_ip": str(dest_ip),
        "dest_port": int(dest_port) if str(dest_port).isdigit() else None,
        "protocol": str(data.get("protocol", "unknown")).upper(),
        "rule_id": rule_id,
        "rule_level": rule_level,
        "severity": severity,
        "signature": str(rule.get("description", "Wazuh Security Alert")),
        "category": ",".join(rule.get("groups", [])[:3]) or "wazuh",
        "mitre_tactics": list(mitre_tactics),
        "mitre_techniques": list(mitre_ids),
    }
    normalized["fingerprint"] = _compute_fingerprint(normalized)
    return normalized


def normalize_suricata_event(
    raw: Dict[str, Any],
    rules_mapping: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Convert a raw Suricata eve.json alert record into the unified event format."""
    alert = raw.get("alert", {}) or {}
    sig_id = str(alert.get("signature_id", "unknown"))
    priority = int(alert.get("severity", 3) or 3)
    severity = _suricata_priority_to_severity(priority)

    mitre_techniques: List[str] = []
    mitre_tactics: List[str] = []
    if rules_mapping and sig_id in rules_mapping.get("suricata_overrides", {}):
        override = rules_mapping["suricata_overrides"][sig_id]
        severity = override.get("severity", severity)
        mitre_techniques = list(override.get("mitre_techniques", []))
        mitre_tactics = list(override.get("mitre_tactics", []))

    dt = parse_timestamp(raw.get("timestamp"))
    normalized: Dict[str, Any] = {
        "timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "timestamp_epoch": dt.timestamp(),
        "source": "suricata",
        "agent_host": str(raw.get("host", "suricata-sensor")),
        "src_ip": str(raw.get("src_ip", "unknown")),
        "dest_ip": str(raw.get("dest_ip", "unknown")),
        "dest_port": int(raw["dest_port"]) if str(raw.get("dest_port", "")).isdigit() else None,
        "protocol": str(raw.get("proto", "unknown")).upper(),
        "rule_id": f"SID:{sig_id}",
        "rule_level": max(1, 13 - (priority * 3)),
        "severity": severity,
        "signature": str(alert.get("signature", "Suricata IDS Alert")),
        "category": str(alert.get("category", "suricata")),
        "mitre_tactics": mitre_tactics,
        "mitre_techniques": mitre_techniques,
    }
    normalized["fingerprint"] = _compute_fingerprint(normalized)
    return normalized


def normalize_all(
    wazuh_alerts: List[Dict[str, Any]],
    suricata_events: List[Dict[str, Any]],
    rules_mapping: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Normalize and chronologically sort events from both Wazuh and Suricata."""
    events: List[Dict[str, Any]] = []
    for item in wazuh_alerts:
        events.append(normalize_wazuh_alert(item, rules_mapping))
    for item in suricata_events:
        events.append(normalize_suricata_event(item, rules_mapping))
    events.sort(key=lambda e: e["timestamp_epoch"])
    return events
