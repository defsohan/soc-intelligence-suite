"""Optional Telegram incident notification module (reads secrets strictly from environment)."""

import html
import os
from typing import Any, Dict, List

import requests

from src.normalization.normalizer import SEVERITY_ORDER
from src.utils.logger import get_logger

logger = get_logger(__name__)


def format_incident_message(incident: Dict[str, Any]) -> str:
    """Format a correlated incident dictionary into an HTML Telegram alert."""
    sources = ", ".join(incident.get("sources", []))
    hosts = ", ".join(incident.get("target_hosts", []))
    rules = ", ".join(incident.get("unique_rules", []))
    mitre = ", ".join(incident.get("mitre_techniques", [])) or "N/A"

    return (
        f"<b>SOC INCIDENT CORRELATED [{html.escape(incident['severity'])}]</b>\n"
        f"<b>ID:</b> <code>{html.escape(incident['incident_id'])}</code>\n"
        f"<b>Source IP:</b> <code>{html.escape(incident['src_ip'])}</code>\n"
        f"<b>Targets:</b> {html.escape(hosts)}\n"
        f"<b>Sources:</b> {html.escape(sources)} ({incident['event_count']} events)\n"
        f"<b>Rules:</b> {html.escape(rules)}\n"
        f"<b>MITRE:</b> {html.escape(mitre)}\n"
        f"<b>Window:</b> {html.escape(incident['first_seen'])} -> {html.escape(incident['last_seen'])}\n"
        f"<b>Summary:</b> {html.escape(incident['summary'])}"
    )


def send_telegram_incidents(
    incidents: List[Dict[str, Any]],
    enabled: bool = False,
    min_severity: str = "HIGH",
    timeout: int = 10,
) -> int:
    """Send incidents meeting ``min_severity`` to Telegram if enabled and credentials exist."""
    if not enabled:
        logger.info("Telegram notifications disabled; skipping dispatch.")
        return 0

    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()

    if not bot_token or not chat_id or "YOUR_" in bot_token:
        logger.warning("Telegram enabled but TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not configured.")
        return 0

    min_rank = SEVERITY_ORDER.get(min_severity.upper(), 3)
    sent = 0
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    for incident in incidents:
        if SEVERITY_ORDER.get(incident.get("severity", "LOW"), 1) < min_rank:
            continue
        payload = {
            "chat_id": chat_id,
            "text": format_incident_message(incident),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        try:
            response = requests.post(url, json=payload, timeout=timeout)
            if response.status_code == 200:
                sent += 1
            else:
                logger.error("Telegram API error (%s): %s", response.status_code, response.text)
        except requests.RequestException as exc:
            logger.error("Failed to send Telegram alert for %s: %s", incident["incident_id"], exc)

    logger.info("Dispatched %d Telegram incident notification(s).", sent)
    return sent
