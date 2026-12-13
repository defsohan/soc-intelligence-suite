"""Tests for Wazuh and Suricata JSONL ingestors."""

import json
import tempfile
import unittest
from pathlib import Path

from src.ingestion.suricata_ingestor import ingest_suricata_eve
from src.ingestion.wazuh_ingestor import ingest_wazuh_alerts


class TestIngestion(unittest.TestCase):
    def test_wazuh_ingestor_skips_malformed_lines(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            tmp.write(json.dumps({"rule": {"id": "5710", "level": 5}}) + "\n")
            tmp.write("{invalid json line\n")
            tmp.write(json.dumps({"rule": {"id": "5712", "level": 10}}) + "\n")
            tmp_path = tmp.name

        try:
            records = ingest_wazuh_alerts(tmp_path)
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]["rule"]["id"], "5710")
            self.assertEqual(records[1]["rule"]["id"], "5712")
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def test_suricata_ingestor_filters_non_alerts(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            tmp.write(json.dumps({"event_type": "alert", "src_ip": "203.0.113.45"}) + "\n")
            tmp.write(json.dumps({"event_type": "flow", "src_ip": "10.10.20.35"}) + "\n")
            tmp.write(json.dumps({"event_type": "dns", "src_ip": "10.10.20.35"}) + "\n")
            tmp_path = tmp.name

        try:
            records = ingest_suricata_eve(tmp_path)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["src_ip"], "203.0.113.45")
        finally:
            Path(tmp_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
