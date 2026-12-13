"""Wazuh alerts.json (JSONL) ingestion module."""

import json
from pathlib import Path
from typing import Any, Dict, List

from src.utils.logger import get_logger

logger = get_logger(__name__)


def ingest_wazuh_alerts(file_path: str) -> List[Dict[str, Any]]:
    """Read Wazuh alerts from a newline-delimited JSON (JSONL) file.

    Malformed lines are skipped with a warning rather than halting ingestion.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Wazuh alerts file not found: {file_path}")

    alerts: List[Dict[str, Any]] = []
    skipped = 0

    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    alerts.append(record)
                else:
                    skipped += 1
            except json.JSONDecodeError as exc:
                skipped += 1
                logger.warning("Skipping malformed Wazuh JSON on line %d: %s", line_no, exc)

    logger.info("Ingested %d Wazuh alerts (%d skipped) from %s", len(alerts), skipped, file_path)
    return alerts
