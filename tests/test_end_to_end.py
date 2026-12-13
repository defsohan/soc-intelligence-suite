"""End-to-end integration test using sanitized sample logs."""

import json
import tempfile
import unittest
from pathlib import Path

from main import run_pipeline
from src.utils.config_loader import load_config


class TestEndToEndPipeline(unittest.TestCase):
    def test_sample_logs_generate_expected_incidents(self):
        cfg = load_config("config/config.yaml")
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = str(Path(tmpdir) / "incidents.jsonl")
            cfg["output"]["incidents_jsonl"] = out_file
            cfg["notifications"]["telegram_enabled"] = False

            summary = run_pipeline(cfg)
            self.assertEqual(summary["wazuh_ingested"], 15)
            self.assertEqual(summary["suricata_ingested"], 10)
            self.assertGreaterEqual(summary["duplicates_suppressed"], 2)
            self.assertEqual(summary["incidents_generated"], 4)

            lines = Path(out_file).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 4)
            incident_ips = {json.loads(line)["src_ip"] for line in lines}
            self.assertEqual(
                incident_ips,
                {"203.0.113.45", "198.51.100.23", "192.0.2.88", "203.0.113.99"},
            )


if __name__ == "__main__":
    unittest.main()
