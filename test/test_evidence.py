"""Evidence schema, deduplication and display tests."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyze.src import report
from common import evidence

ROOT = Path(__file__).resolve().parents[1]


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.source = self.path / "evidence.jsonl"

    def test_schema_and_completion_required(self):
        for content in [
            "",
            "{}",
            '{"schema":1}',
            '{"schema":1}\n{"complete":1}',
            '{"schema":1}\n{"complete":0}\n{}',
            '{"schema":2}\n{"complete":0}',
            '{"schema":1}\n{"unknown":{}}\n{"complete":1}',
        ]:
            self.source.write_text(content)
            with self.assertRaises((ValueError, RuntimeError)):
                list(evidence.observations(self.source))
        self.source.write_text('{"schema":1}\n{"complete":0}')
        self.assertEqual(list(evidence.observations(self.source)), [])

    def test_filters_projection_and_deduplication(self):
        rows = [
            {"file": {"fd.name": "/tmp/test", "proc.exepath": "/usr/bin/dockerd"}},
            {"file": {"fd.name": "/tmp/keep", "evt.buffer": "private-canary"}},
            {"file": {"fd.name": "/tmp/keep"}},
            {"process": {"proc.name": "journalctl"}},
            {"process": {"proc.name": "bash", "proc.aname[1]": "runner"}},
            {"container": {"container.id": "host"}},
            {"container": {"container.id": "abc", "container.name": "build"}},
            {
                "container": {
                    "container.id": "abc",
                    "container.name": "<NA>",
                    "container.image.tag": "v1",
                }
            },
            {"connection": {"fd.sip": "127.0.0.1"}},
            {"connection": {"fd.sip": "2606:4700:4700::1111", "fd.sport": 443}},
        ]
        with self.source.open("w") as stream:
            for row in [{"schema": 1}, *rows, {"complete": len(rows)}]:
                print(json.dumps(row), file=stream)
        with patch.dict(os.environ, {flag: "true" for flag, _ in evidence.FILES.values()}):
            evidence.prepare(self.path, ROOT / "test/config-files/filters_test.config")
        files = (self.path / "files_written.txt").read_text()
        self.assertEqual(json.loads(files)["fd.name"], "/tmp/keep")
        self.assertNotIn("private-canary", files)
        self.assertEqual(json.loads((self.path / "proc.txt").read_text())["proc.aname.1"], "runner")
        container = json.loads((self.path / "containers.txt").read_text())
        self.assertEqual(
            container,
            {"container.id": "abc", "container.name": "build", "container.image.tag": "v1"},
        )
        self.assertEqual(json.loads((self.path / "outbound.txt").read_text())["fd.sport"], 443)
        self.assertEqual((self.path / "dns_extract_json.txt").read_text(), "")

    def test_quoted_conjunctions_preserve_filter_values(self):
        config = self.path / "filters.config"
        cases = [
            ('fd.name == "/tmp/research and development"', "/tmp/research and development"),
            (r'fd.name matches "^/tmp/a and b\\.txt$"', "/tmp/a and b.txt"),
            (r'fd.name in {"other", "a \"quote\" and b"}', 'a "quote" and b'),
            (r'fd.name == "a and b\\"', "a and b\\"),
        ]
        for expression, filename in cases:
            with self.subTest(expression=expression):
                rule = {"condition": expression + ' and proc.name == "touch"'}
                config.write_text(json.dumps({"written_files": [rule]}))
                (tests,) = evidence.exclusions(config)["file"]
                row = {"fd.name": filename, "proc.name": "touch"}
                self.assertTrue(all(test(row) for test in tests))
                self.assertFalse(all(test({**row, "proc.name": "cat"}) for test in tests))
                self.assertFalse(all(test({**row, "fd.name": "keep"}) for test in tests))

    def test_unterminated_filter_string_fails(self):
        config = self.path / "filters.config"
        rule = {"condition": 'fd.name == "a and b'}
        config.write_text(json.dumps({"written_files": [rule]}))
        with self.assertRaises(ValueError):
            evidence.exclusions(config)

    def test_unsupported_filters_fail(self):
        with self.assertRaises(ValueError):
            evidence.predicate("process", 'proc.cmdline matches "secret"')

    def test_bounded_markdown_and_reputation(self):
        row = {
            "domain": "a|`\n![image](https://example.com)",
            "reputation": "Review",
            "Community score": -2,
            "Malicious engines": 1,
            "Suspicious engines": 0,
        }
        lines = report.section("DNS", ("domain", *report.REPUTATION), [row] * 2000, True)
        text = "\n".join(lines)
        self.assertIn("Reputation (Review): 2000", text)
        self.assertIn("Showing 500 of 2000", text)
        self.assertNotIn("a|`", text)
        self.assertIn("`-2`", text)
        self.assertLess(len(text.encode()), 115 * 1024)
