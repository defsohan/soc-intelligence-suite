"""IP-based sliding-window security event correlation engine."""

import hashlib
from collections import defaultdict
from typing import Any, Dict, List

from src.normalization.normalizer import SEVERITY_ORDER
from src.utils.logger import get_logger

logger = get_logger(__name__)


def _highest_severity(events: List[Dict[str, Any]], cross_source: bool) -> str:
    best = "LOW"
    for event in events:
        sev = event.get("severity", "LOW")
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(best, 0):
            best = sev
    if cross_source:
        if best == "MEDIUM":
            return "HIGH"
        if best == "HIGH":
            return "CRITICAL"
    return best


def _build_incident(src_ip: str, cluster: List[Dict[str, Any]]) -> Dict[str, Any]:
    sources = sorted({e["source"] for e in cluster})
    cross_source = len(sources) > 1
    unique_rules = sorted({e["rule_id"] for e in cluster})
    unique_hosts = sorted({e["agent_host"] for e in cluster})
    mitre_techniques = sorted({t for e in cluster for t in e.get("mitre_techniques", [])})
    mitre_tactics = sorted({t for e in cluster for t in e.get("mitre_tactics", [])})
    signatures = sorted({e["signature"] for e in cluster})

    first_seen = cluster[0]["timestamp"]
    last_seen = cluster[-1]["timestamp"]
    duration_sec = round(cluster[-1]["timestamp_epoch"] - cluster[0]["timestamp_epoch"], 2)
    severity = _highest_severity(cluster, cross_source=cross_source)

    raw_id = f"{src_ip}|{first_seen}|{len(cluster)}|{','.join(unique_rules)}"
    incident_id = "INC-" + hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:10].upper()

    correlation_type = (
        "cross_source_ip_correlation" if cross_source else "single_source_ip_burst"
    )
    summary = (
        f"Correlated {len(cluster)} security events from {src_ip} across "
        f"{', '.join(sources)} targeting {', '.join(unique_hosts)} "
        f"within {duration_sec}s ({len(unique_rules)} unique rules)."
    )

    return {
        "incident_id": incident_id,
        "correlation_type": correlation_type,
        "severity": severity,
        "src_ip": src_ip,
        "target_hosts": unique_hosts,
        "sources": sources,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "window_duration_seconds": duration_sec,
        "event_count": len(cluster),
        "unique_rules": unique_rules,
        "signatures": signatures,
        "mitre_tactics": mitre_tactics,
        "mitre_techniques": mitre_techniques,
        "summary": summary,
        "events": [
            {
                "timestamp": e["timestamp"],
                "source": e["source"],
                "agent_host": e["agent_host"],
                "rule_id": e["rule_id"],
                "severity": e["severity"],
                "signature": e["signature"],
            }
            for e in cluster
        ],
    }


def correlate_by_ip(
    events: List[Dict[str, Any]],
    window_seconds: int = 300,
    min_events_for_incident: int = 3,
    cross_source_min_events: int = 2,
) -> List[Dict[str, Any]]:
    """Group normalized events by source IP within a rolling time window (default: 5 minutes)."""
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for event in sorted(events, key=lambda e: e["timestamp_epoch"]):
        src_ip = event.get("src_ip")
        if not src_ip or src_ip == "unknown":
            continue
        grouped[src_ip].append(event)

    incidents: List[Dict[str, Any]] = []

    for src_ip, ip_events in grouped.items():
        cluster: List[Dict[str, Any]] = []
        cluster_start = 0.0

        for event in ip_events:
            ts = event["timestamp_epoch"]
            if not cluster:
                cluster = [event]
                cluster_start = ts
            elif (ts - cluster_start) <= window_seconds:
                cluster.append(event)
            else:
                sources_count = len({e["source"] for e in cluster})
                if len(cluster) >= min_events_for_incident or (
                    sources_count > 1 and len(cluster) >= cross_source_min_events
                ):
                    incidents.append(_build_incident(src_ip, cluster))
                cluster = [event]
                cluster_start = ts

        if cluster:
            sources_count = len({e["source"] for e in cluster})
            if len(cluster) >= min_events_for_incident or (
                sources_count > 1 and len(cluster) >= cross_source_min_events
            ):
                incidents.append(_build_incident(src_ip, cluster))

    incidents.sort(key=lambda inc: inc["first_seen"])
    logger.info(
        "Correlation complete: %d incidents generated from %d events (window=%ds)",
        len(incidents),
        len(events),
        window_seconds,
    )
    return incidents
