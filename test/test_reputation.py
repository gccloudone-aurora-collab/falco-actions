"""Offline checks for the optional analyze report enrichment."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from analyze.src.integrations import reputation


def response(malicious=0, suspicious=0, score=-4):
    stats = {"malicious": malicious, "suspicious": suspicious, "undetected": 10}
    return {"data": {"attributes": {"reputation": score, "last_analysis_stats": stats}}}


class TestReputation(unittest.TestCase):
    def setUp(self):
        opener = patch.object(reputation, "build_opener")
        self.open = opener.start().return_value.open
        self.addCleanup(opener.stop)
        self.client = reputation.ReputationClient("test-key")

    def test_verdict_and_counts(self):
        for m, s, verdict in [
            (0, 0, "No detections"),
            (1, 0, "Review"),
            (0, 2, "Review"),
            (3, 0, "Suspicious"),
            (0, 3, "Suspicious"),
        ]:
            with self.subTest(m=m, s=s):
                self.assertEqual(
                    reputation.classify(response(m, s)),
                    {
                        "reputation": verdict,
                        "Community score": -4,
                        "Malicious engines": m,
                        "Suspicious engines": s,
                    },
                )

    def test_incomplete_reports(self):
        for stats in [
            None,
            {},
            {"malicious": 0},
            {"malicious": 0, "suspicious": 0},
            {"malicious": "0", "suspicious": 0},
            {"malicious": -1, "suspicious": 1},
        ]:
            attrs = {"last_analysis_stats": stats, "reputation": 0}
            report = reputation.classify({"data": {"attributes": attrs}})
            self.assertEqual(report["reputation"], "Unknown")
            self.assertEqual(report["Community score"], 0)

    def test_skip_local_and_malformed_values(self):
        for mode, values in {
            "ips": [
                "10.0.0.1",
                "127.0.0.1",
                "169.254.169.254",
                "100.64.0.1",
                "224.0.0.1",
                "::1",
                "::ffff:10.0.0.1",
                "fe80::1%eth0",
                "fec0::1",
                "fd00::1",
                None,
                "bad",
            ],
            "domains": [
                "localhost",
                "box",
                "db.LOCAL.",
                "node.internal",
                "abc.home.arpa",
                "a..com",
                "a.com/path",
                "a.com?secret",
                "127.0.0.1",
                "-x.net",
                None,
            ],
            "hashes": [None, "a" * 63, "z" * 64],
        }.items():
            for value in values:
                self.assertEqual(self.client.lookup(mode, value)["reputation"], "Skipped")
        self.open.assert_not_called()

    def test_report_files_and_deduplication(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "output"
            dest.mkdir()
            rows = {
                "ips": [
                    {"fd.sip": "8.8.8.8", "proc.name": "curl"},
                    {"fd.sip": "8.8.8.8"},
                    {"fd.sip": "2606:4700:4700::1111"},
                ],
                "domains": [{"domain": "GitHub.com."}, {}, {"domain": "github.com"}],
                "hashes": [{"sha256": "A" * 64, "filename": "/bin/test"}],
            }
            args = ["reputation.py", "--output-dir", str(dest)]
            for mode, records in rows.items():
                path = root / mode
                path.write_text("".join(json.dumps(row) + "\n" for row in records))
                args.extend([f"--{mode}", str(path)])

            self.open.side_effect = lambda *a, **kw: io.BytesIO(json.dumps(response(3)).encode())
            with (
                patch.object(sys, "argv", args),
                patch.dict(os.environ, {"REPUTATION_API_KEY": "test-key"}),
            ):
                reputation.main()

            paths = []
            for call in self.open.call_args_list:
                request = call.args[0]
                self.assertEqual(request.get_method(), "GET")
                self.assertEqual(request.get_header("X-apikey"), "test-key")
                self.assertTrue(0 < call.kwargs["timeout"] <= 5)
                paths.append(request.full_url)
            self.assertEqual(
                paths,
                [
                    "https://www.virustotal.com/api/v3/" + path
                    for path in (
                        "ip_addresses/8.8.8.8",
                        "domains/github.com",
                        "files/" + "a" * 64,
                        "ip_addresses/2606:4700:4700::1111",
                    )
                ],
            )
            for mode, records in rows.items():
                self.assertEqual(
                    [json.loads(line) for line in (root / mode).read_text().splitlines()], records
                )
                actual = [json.loads(line) for line in (dest / mode).read_text().splitlines()]
                self.assertEqual(len(actual), len(records))
                for row, enriched in zip(records, actual, strict=True):
                    expected = (
                        reputation.result("Suspicious", -4, 3, 0)
                        if row
                        else reputation.result("Skipped")
                    )
                    self.assertEqual(enriched, {**row, **expected})

    def test_missing_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ips"
            path.write_text('{"fd.sip":"8.8.8.8"}\n')
            args = ["reputation.py", "--output-dir", tmp, "--ips", str(path)]
            with (
                patch.object(sys, "argv", args),
                patch.dict(os.environ, {"REPUTATION_API_KEY": ""}),
            ):
                reputation.main()
            self.open.assert_not_called()
            self.assertEqual(path.read_text(), '{"fd.sip":"8.8.8.8"}\n')

    def test_unknown_cached_and_next_lookup_still_runs(self):
        self.open.side_effect = [
            HTTPError("", 404, "", Message(), None),
            io.BytesIO(b"invalid"),
            io.BytesIO(json.dumps(response()).encode()),
        ]
        for value in ["github.com", "github.com", "pypi.org"]:
            self.assertEqual(self.client.lookup("domains", value)["reputation"], "Unknown")
        self.assertEqual(self.client.lookup("ips", "8.8.8.8")["reputation"], "No detections")
        self.assertEqual(self.open.call_count, 3)

    def test_stop_on_auth_quota_or_outage_without_logging_secrets(self):
        errors = [HTTPError("", code, "test-key", Message(), None) for code in (401, 403, 429, 503)]
        for error in [*errors, TimeoutError("test-key")]:
            client = reputation.ReputationClient("test-key")
            self.open.reset_mock()
            self.open.side_effect = error
            with redirect_stderr(io.StringIO()) as log:
                self.assertEqual(client.lookup("domains", "github.com")["reputation"], "Unknown")
                self.assertEqual(client.lookup("ips", "8.8.8.8")["reputation"], "Skipped")
            self.assertNotIn("test-key", log.getvalue())
            self.open.assert_called_once()

    def test_time_budget(self):
        with (
            patch.object(reputation.time, "monotonic", return_value=self.client.deadline),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(self.client.lookup("ips", "8.8.8.8")["reputation"], "Skipped")
        self.open.assert_not_called()

    def test_no_redirect(self):
        self.assertIsNone(
            reputation.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.test/")
        )
