"""Regression tests for structured network evidence and summary rendering."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyze.src import report
from common import evidence

ROOT = Path(__file__).resolve().parents[1]
STAMP = 1_700_000_000_000_000_000


class NetworkEvidenceTests(unittest.TestCase):
    def test_projection_and_summary(self):
        connection = {
            "fd.sip": "127.0.0.1",
            "fd.sport": "443",
            "fd.l4proto": "tcp",
            "proc.pid": "42",
            "proc.name": "jf",
            "proc.exepath": "/opt/jf",
            "evt.type": "connect",
            "evt.rawres": "0",
            "result": "success",
            "dns.domain": "example.com",
            "timestamp_ns": STAMP + 1,
            "evt.buffer": "private-canary",
        }
        dns = {
            "domain": "example.com",
            "answer": "127.0.0.1",
            "ttl": 60,
            "fd.sip": "127.0.0.53",
            "fd.sport": 53,
            "fd.l4proto": "udp",
            "proc.pid": 42,
            "proc.name": "jf",
            "timestamp_ns": STAMP,
        }
        observations = [
            {"connection": connection},
            {"connection": connection},  # exact duplicate, not another observation
            {"connection": {**connection, "timestamp_ns": STAMP + 2}},
            {"connection": {**connection, "evt.rawres": -115, "result": "pending"}},
            {"connection": {**connection, "evt.rawres": -111, "result": "failed"}},
            {"connection": {**connection, "fd.sport": 0}},
            {"connection": {**connection, "fd.sip": "::"}},
            {"connection": {**connection, "fd.sip": "2001:db8::1", "dns.domain": None}},
            {"connection": {"fd.sip": "1.1.1.1", "fd.sport": 443}},
            {
                "connection": {
                    **connection,
                    "fd.sip": "127.0.0.53",
                    "fd.sport": 53,
                    "fd.l4proto": "udp",
                    "evt.type": "sendto",
                    "evt.rawres": 20,
                    "dns.domain": None,
                }
            },
            {"dns": dns},
            {"dns": {**dns, "answer": "2001:db8::1"}},
            {"dns": {"domain": "unresolved.example"}},
        ]
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            source = directory / "evidence.jsonl"
            records = [{"schema": 1}, *observations, {"complete": len(observations)}]
            source.write_text("".join(json.dumps(row) + "\n" for row in records))
            summary = directory / "summary"
            (directory / "detection_events.json").touch()
            settings = {
                "EXTRACT_CONNECTIONS": "true",
                "EXTRACT_DNS": "true",
                "GITHUB_STEP_SUMMARY": str(summary),
                "GITHUB_OUTPUT": str(directory / "outputs"),
            }
            with patch.dict(os.environ, settings, clear=True):
                evidence.prepare(directory, ROOT / "analyze/src/filters.config")
                report.summary(directory)
            rows = list(report.rows(directory / "outbound.txt"))
            self.assertEqual(len(rows), 6)
            group = next(
                row
                for row in rows
                if row["result"] == "success"
                and row["fd.sip"] == "127.0.0.1"
                and row["fd.sport"] == 443
            )
            self.assertEqual(group["observations"], 2)
            self.assertEqual(group["first_seen_ns"], STAMP + 1)
            self.assertEqual(group["last_seen_ns"], STAMP + 2)
            self.assertEqual(group["proc.pid"], 42)
            self.assertEqual(group["dns.domain"], "example.com")
            legacy = next(row for row in rows if row["fd.sip"] == "1.1.1.1")
            self.assertEqual(legacy["result"], "unknown")
            self.assertIsNone(legacy["first_seen_ns"])
            dns_rows = list(report.rows(directory / "dns_extract_json.txt"))
            self.assertEqual(len(dns_rows), 3)
            self.assertIn("2001:db8::1", {row["answer"] for row in dns_rows})
            text = summary.read_text()
            for expected in (
                "Outbound TCP connection observations (groups): 4",
                "Outbound UDP observations (groups): 1",
                "Legacy network observations (groups): 1",
                "DNS response observations (groups): 3",
                "2023-11-14 22:13:20.000000001Z",
                "pending",
                "failed",
                "unknown",
                "example.com",
            ):
                self.assertIn(expected, text)
            self.assertNotIn("private-canary", text)
            self.assertNotIn("private-canary", str(rows))
            summary.write_text("")
            with patch.dict(os.environ, {**settings, "REPORT_DETAILS": "false"}, clear=True):
                report.summary(directory)
            self.assertNotIn("example.com", summary.read_text())
            self.assertNotIn("127.0.0.1", summary.read_text())

    def test_dns_opt_out_and_invalid_metadata(self):
        row = {
            "fd.sip": "1.1.1.1",
            "fd.sport": 443,
            "fd.l4proto": "tcp",
            "evt.type": "connect",
            "evt.rawres": 0,
            "result": "success",
            "dns.domain": "example.com",
        }
        with patch.dict(os.environ, {}, clear=True):
            projected = evidence.project("connection", row)
            self.assertIsNone(projected["dns.domain"])
        for port in (0, -1, 65536, "invalid"):
            self.assertIsNone(evidence.project("connection", {**row, "fd.sport": port}))
        self.assertIsNone(evidence.project("connection", {**row, "fd.sip": "invalid"}))
        self.assertEqual(
            evidence.project("connection", {**row, "result": "invalid"})["result"], "unknown"
        )
        self.assertEqual(
            evidence.project("connection", {**row, "evt.rawres": None})["result"], "unknown"
        )
