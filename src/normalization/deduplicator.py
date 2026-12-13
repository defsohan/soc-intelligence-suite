"""Event deduplication within a configurable time window."""

from typing import Any, Dict, List, Tuple

from src.utils.logger import get_logger

logger = get_logger(__name__)


def deduplicate_events(
    events: List[Dict[str, Any]],
    window_seconds: int = 60,
) -> Tuple[List[Dict[str, Any]], int]:
    """Remove duplicate events sharing the same fingerprint within ``window_seconds``.

    Events should be chronologically ordered. Returns ``(unique_events, duplicate_count)``.
    """
    sorted_events = sorted(events, key=lambda e: e["timestamp_epoch"])
    last_seen: Dict[str, float] = {}
    unique_events: List[Dict[str, Any]] = []
    duplicates = 0

    for event in sorted_events:
        fp = event["fingerprint"]
        ts = event["timestamp_epoch"]
        prev_ts = last_seen.get(fp)

        if prev_ts is not None and (ts - prev_ts) <= window_seconds:
            duplicates += 1
            continue

        last_seen[fp] = ts
        unique_events.append(event)

    logger.info(
        "Deduplication complete: %d unique events retained, %d duplicates suppressed (window=%ds)",
        len(unique_events),
        duplicates,
        window_seconds,
    )
    return unique_events, duplicates
