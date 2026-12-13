"""Tests for alert normalization and deduplication."""

import unittest

from src.normalization.deduplicator import deduplicate_events
from src.normalization.normalizer import normalize_suricata_event, normalize_wazuh_alert


class TestNormalization(unittest.TestCase):
    def test_normalize_wazuh_alert(self):
        raw = {
            "timestamp": "2026-12-10T10:00:05.120+0000",
            "rule": {"id": "5712", "level": 10, "description": "SSH brute force", "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}},
            "agent": {"name": "soc-lab-manager", "ip": "10.10.20.10"},
            "data": {"srcip": "203.0.113.45", "dstport": "22"},
        }
        norm = normalize_wazuh_alert(raw)
        self.assertEqual(norm["source"], "wazuh")
        self.assertEqual(norm["src_ip"], "203.0.113.45")
        self.assertEqual(norm["severity"], "HIGH")
        self.assertEqual(norm["mitre_techniques"], ["T1110"])

    def test_normalize_suricata_alert(self):
        raw = {
            "timestamp": "2026-12-10T10:00:02.110000+0000",
            "event_type": "alert",
            "host": "ubuntu-sensor-01",
            "src_ip": "203.0.113.45",
            "dest_ip": "10.10.20.10",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {"signature_id": 2001219, "signature": "ET SCAN Potential SSH Scan", "severity": 2},
        }
        norm = normalize_suricata_event(raw)
        self.assertEqual(norm["source"], "suricata")
        self.assertEqual(norm["rule_id"], "SID:2001219")
        self.assertEqual(norm["severity"], "MEDIUM")

    def test_deduplicate_events_suppresses_within_window(self):
        base = {
            "timestamp": "2026-12-10T10:00:05Z",
            "timestamp_epoch": 1796896805.0,
            "fingerprint": "abc123",
        }
        dup = {
            "timestamp": "2026-12-10T10:00:25Z",
            "timestamp_epoch": 1796896825.0,
            "fingerprint": "abc123",
        }
        later = {
            "timestamp": "2026-12-10T10:02:00Z",
            "timestamp_epoch": 1796896920.0,
            "fingerprint": "abc123",
        }
        unique, suppressed = deduplicate_events([base, dup, later], window_seconds=60)
        self.assertEqual(len(unique), 2)
        self.assertEqual(suppressed, 1)


if __name__ == "__main__":
    unittest.main()
