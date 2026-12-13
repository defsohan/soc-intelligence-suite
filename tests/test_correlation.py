"""Tests for 5-minute IP sliding-window correlation."""

import unittest

from src.correlation.correlator import correlate_by_ip


def _make_event(ts_epoch: float, ts_str: str, source: str, src_ip: str, rule_id: str, severity: str = "MEDIUM"):
    return {
        "timestamp": ts_str,
        "timestamp_epoch": ts_epoch,
        "source": source,
        "agent_host": "soc-lab-manager",
        "src_ip": src_ip,
        "rule_id": rule_id,
        "severity": severity,
        "signature": f"Rule {rule_id}",
        "mitre_tactics": ["Credential Access"],
        "mitre_techniques": ["T1110"],
    }


class TestCorrelation(unittest.TestCase):
    def test_cross_source_correlation_within_5_minutes(self):
        events = [
            _make_event(1000.0, "2026-12-10T10:00:00Z", "suricata", "203.0.113.45", "SID:2001219", "HIGH"),
            _make_event(1060.0, "2026-12-10T10:01:00Z", "wazuh", "203.0.113.45", "5712", "HIGH"),
        ]
        incidents = correlate_by_ip(events, window_seconds=300, min_events_for_incident=3, cross_source_min_events=2)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["correlation_type"], "cross_source_ip_correlation")
        self.assertEqual(incidents[0]["severity"], "CRITICAL")
        self.assertEqual(incidents[0]["sources"], ["suricata", "wazuh"])

    def test_events_outside_5_minute_window_do_not_merge(self):
        events = [
            _make_event(1000.0, "2026-12-10T10:00:00Z", "wazuh", "192.0.2.88", "5710"),
            _make_event(1400.0, "2026-12-10T10:06:40Z", "wazuh", "192.0.2.88", "5760"),
        ]
        incidents = correlate_by_ip(events, window_seconds=300, min_events_for_incident=2)
        self.assertEqual(len(incidents), 0)


if __name__ == "__main__":
    unittest.main()
