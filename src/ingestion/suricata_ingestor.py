"""Suricata eve.json (JSONL) ingestion module."""

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from src.utils.logger import get_logger

logger = get_logger(__name__)


def ingest_suricata_eve(
    file_path: str,
    event_types: Optional[Iterable[str]] = ("alert",),
) -> List[Dict[str, Any]]:
    """Read Suricata events from an eve.json file, filtering by event_type.

    By default only ``alert`` events are kept for security correlation.
    Pass ``event_types=None`` to ingest all valid JSON records.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Suricata eve.json file not found: {file_path}")

    allowed = set(event_types) if event_types is not None else None
    events: List[Dict[str, Any]] = []
    skipped = 0
    filtered_out = 0

    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                skipped += 1
                logger.warning("Skipping malformed Suricata JSON on line %d: %s", line_no, exc)
                continue

            if not isinstance(record, dict):
                skipped += 1
                continue

            if allowed is not None and record.get("event_type") not in allowed:
                filtered_out += 1
                continue

            events.append(record)

    logger.info(
        "Ingested %d Suricata alert events (%d non-alert filtered, %d malformed skipped) from %s",
        len(events),
        filtered_out,
        skipped,
        file_path,
    )
    return events
