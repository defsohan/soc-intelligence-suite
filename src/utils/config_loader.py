"""Configuration loader supporting YAML, JSON, and INI files with .env overrides."""

import configparser
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


DEFAULT_CONFIG: Dict[str, Any] = {
    "logging": {"level": "INFO"},
    "inputs": {
        "wazuh_alerts": "examples/sample_wazuh_alerts.json",
        "suricata_eve": "examples/sample_suricata_eve.json",
    },
    "normalization": {
        "dedup_window_seconds": 60,
        "rules_mapping_path": "config/rules_mapping.json",
    },
    "correlation": {
        "window_seconds": 300,
        "min_events_for_incident": 3,
        "cross_source_min_events": 2,
    },
    "output": {
        "incidents_jsonl": "output/incidents.jsonl",
    },
    "notifications": {
        "telegram_enabled": False,
        "min_severity": "HIGH",
    },
}


def _parse_scalar(val: str) -> Any:
    cleaned = val.strip()
    if not cleaned:
        return ""
    if (cleaned.startswith('"') and cleaned.endswith('"')) or (
        cleaned.startswith("'") and cleaned.endswith("'")
    ):
        return cleaned[1:-1]
    low = cleaned.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none"):
        return None
    try:
        return int(cleaned)
    except ValueError:
        try:
            return float(cleaned)
        except ValueError:
            return cleaned


def _simple_yaml_load(text: str) -> Dict[str, Any]:
    """Fallback parser for flat/two-level YAML configs when PyYAML is unavailable."""
    result: Dict[str, Any] = {}
    current_section: Optional[str] = None
    for raw_line in text.splitlines():
        # Strip inline comments outside quotes
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key = key.strip()
        val = val.strip()
        if indent == 0:
            if val == "":
                result[key] = {}
                current_section = key
            else:
                result[key] = _parse_scalar(val)
                current_section = None
        elif current_section is not None and isinstance(result.get(current_section), dict):
            result[current_section][key] = _parse_scalar(val)
    return result


def load_dotenv_file(env_path: str = ".env") -> None:
    """Load simple KEY=VALUE pairs from a .env file into os.environ if not already set."""
    path = Path(env_path)
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def load_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    """Load YAML or JSON configuration merged over safe defaults."""
    load_dotenv_file()
    config = json.loads(json.dumps(DEFAULT_CONFIG))

    if config_path:
        path = Path(config_path)
        if not path.is_file():
            raise FileNotFoundError(f"Configuration file not found: {config_path}")
        suffix = path.suffix.lower()
        text = path.read_text(encoding="utf-8")
        if suffix in (".yaml", ".yml"):
            loaded = (yaml.safe_load(text) if yaml is not None else _simple_yaml_load(text)) or {}
        elif suffix == ".json":
            loaded = json.loads(text)
        else:
            raise ValueError(f"Unsupported config format: {suffix}")
        config = _deep_merge(config, loaded)

    env_tg = os.getenv("TELEGRAM_ENABLED")
    if env_tg is not None:
        config["notifications"]["telegram_enabled"] = env_tg.lower() in ("1", "true", "yes")

    return config


def load_ini_settings(ini_path: str) -> Dict[str, Dict[str, str]]:
    """Load optional INI settings file (e.g., threat_intel.ini)."""
    path = Path(ini_path)
    if not path.is_file():
        return {}
    parser = configparser.ConfigParser()
    parser.read(path, encoding="utf-8")
    return {section: dict(parser.items(section)) for section in parser.sections()}
