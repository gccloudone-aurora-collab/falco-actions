"""Offline contracts for Analyze rule downloads and recording cleanup."""

import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyze.src import download_rules

ROOT = Path(__file__).resolve().parents[1]
URL = "https://rules.example.org/demo.yaml?version=1"
RULES = b"- rule: Demo\n"


class DownloadTests(unittest.TestCase):
    def setUp(self):
        transport = patch.object(download_rules, "HTTPSConnection")
        self.addCleanup(transport.stop)
        self.transport = transport.start()
        self.connection = self.transport.return_value
        self.response = self.connection.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.length = None
        self.response.read.return_value = RULES

    def test_direct_request(self):
        digest = hashlib.sha256(RULES).hexdigest().upper()
        self.assertEqual(download_rules.download(URL, digest), RULES)
        self.transport.assert_called_once_with("rules.example.org", None, timeout=15)
        self.connection.request.assert_called_once_with("GET", "/demo.yaml?version=1")
        self.response.read.assert_called_once_with(1024 * 1024 + 1)
        self.connection.close.assert_called_once()

    def test_invalid_input_before_request(self):
        for url in (
            "http://example.org",
            "file:///tmp/example",
            "https://user:pass@example.org",
            "https:///empty",
            URL + "#fragment",
            URL + "\n",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                download_rules.download(url, "")
        with self.assertRaises(ValueError):
            download_rules.download(URL, "invalid")
        self.transport.assert_not_called()

    def test_reject_response(self):
        for status, data, length, digest in (
            (302, RULES, None, ""),
            (404, RULES, None, ""),
            (200, b" ", None, ""),
            (200, RULES, 100, ""),
            (200, b"x" * (1024 * 1024 + 1), None, ""),
            (200, RULES, None, "a" * 64),
        ):
            self.response.status = status
            self.response.length = length
            self.response.read.return_value = data
            with self.subTest(status=status, size=len(data)), self.assertRaises(ValueError):
                download_rules.download(URL, digest)

    def test_timeout_and_size_boundary(self):
        data = b"x" * (1024 * 1024)
        self.response.read.return_value = data
        self.assertEqual(download_rules.download(URL, ""), data)
        self.response.read.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            download_rules.download(URL, "")
        self.assertEqual(self.connection.close.call_count, 2)


class AnalyzeTests(unittest.TestCase):
    def test_rule_selection_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            action = root / "analyze"
            src = action / "src"
            src.mkdir(parents=True)
            (root / "common").mkdir()
            (root / "common/evidence.py").touch()
            (src / "report.py").touch()
            (src / "download_rules.py").write_text(
                "import os, pathlib\n"
                "pathlib.Path(os.environ['RECORDING'], 'custom_rules.yaml').write_text('ok')\n"
            )
            (src / "replay.sh").write_text(
                'test "$CUSTOM_RULE_FILE" = "$EXPECTED" && test -s "$CUSTOM_RULE_FILE"\n'
            )
            docker = root / "docker"
            docker.write_text("#!/bin/sh\nexit 0\n")
            docker.chmod(0o700)
            local = root / "local.yaml"
            local.write_bytes(RULES)
            recording = root / "gbs.123456789abc"
            remote = recording / "custom_rules.yaml"
            for source, legacy, digest, expected in (
                (str(local), "", "", local),
                ("", str(local), "", local),
                (URL, "", "", remote),
                (URL, "", hashlib.sha256(b"ok").hexdigest(), remote),
                (URL, str(local), "", None),
                (str(local), "", "a" * 64, None),
                ("", "", "a" * 64, None),
            ):
                recording.mkdir()
                for name in ("ready", "capture.scap", "evidence.jsonl"):
                    (recording / name).write_text("fixture")
                env = dict(
                    os.environ,
                    PATH=tmp + os.pathsep + os.environ["PATH"],
                    RUNNER_TEMP=tmp,
                    GBS_RECORDING=str(recording),
                    ACTION_PATH=str(action),
                    POLICY_FILE=source,
                    CUSTOM_RULE_FILE=legacy,
                    POLICY_SHA256=digest,
                    REQUESTED_REF="",
                    FILTERS_CONFIG="",
                    EXTRACT_HASHES="false",
                    VERBOSE="false",
                    REPUTATION_API_KEY="",
                    EXPECTED=str(expected),
                )
                result = subprocess.run(
                    ["bash", str(ROOT / "analyze/src/analyze.sh")],
                    env=env,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, int(expected is None), result.stderr)
                self.assertFalse(recording.exists())
                self.assertTrue(local.exists())
