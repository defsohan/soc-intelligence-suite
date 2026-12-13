"""Write correlated security incidents to JSONL format."""

import json
from pathlib import Path
from typing import Any, Dict, List

from src.utils.logger import get_logger

logger = get_logger(__name__)


def write_incidents_jsonl(incidents: List[Dict[str, Any]], output_path: str) -> Path:
    """Persist correlated incidents as newline-delimited JSON (JSONL)."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as handle:
        for incident in incidents:
            handle.write(json.dumps(incident, ensure_ascii=False) + "\n")

    logger.info("Wrote %d incidents to %s", len(incidents), path)
    return path
