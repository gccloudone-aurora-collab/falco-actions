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

    def test_removed_container_summary_uses_only_observed_ids(self):
        identifier = "25d9b3d8feef"
        rows = [{"container": {"container.id": key}} for key in (identifier, "system.slice")]
        records = [{"schema": 1}, *rows, {"complete": len(rows)}]
        self.source.write_text("".join(json.dumps(record) + "\n" for record in records))
        events = [
            ("f" * 64, "unrelated", "private-canary:v1"),
            (identifier.ljust(64, "0"), "build", "registry:5000/org/app:v3@sha256:abc"),
        ]
        with (
            patch.dict(os.environ, {"EXTRACT_CONTAINERS": "true"}, clear=True),
            patch.object(evidence, "docker_rows", side_effect=[[], events]),
        ):
            evidence.prepare(self.path, ROOT / "test/config-files/filters_test.config")
        text, _ = self.render_detections([], EXTRACT_CONTAINERS="true")
        self.assertIn("Containers: 1", text)
        self.assertIn("| `25d9b3d8feef` | `build` | `registry:5000/org/app` | `v3` |", text)
        self.assertNotIn("system.slice", text)
        self.assertNotIn("private-canary", text)

    def test_docker_only_fills_missing_fields(self):
        identifier = "a" * 64
        row = {"container.id": identifier, "container.name": "original"}
        with patch.object(evidence, "docker_rows", return_value=[(identifier, "new", "app:v2")]):
            evidence.enrich_containers({identifier: row})
        self.assertEqual(row["container.name"], "original")
        self.assertEqual(row["container.image.repository"], "app")
        self.assertEqual(row["container.image.tag"], "v2")
        self.assertEqual(
            evidence.image_fields("registry:5000/org/app@sha256:abc"),
            {"container.image.repository": "registry:5000/org/app"},
        )
        self.assertEqual(evidence.image_fields("sha256:abc"), {})

    def test_docker_unavailable_keeps_observed_id(self):
        identifier = "b" * 12
        row = {"container.id": identifier}
        with patch.object(evidence.subprocess, "run", side_effect=OSError):
            evidence.enrich_containers({identifier: row})
        self.assertEqual(row, {"container.id": identifier})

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

    def test_sections_without_tables_have_no_toggle(self):
        for records, detailed in [([], True), ([{"domain": "example.com"}], False)]:
            lines = report.section("DNS", ("domain",), records, detailed)
            self.assertEqual(lines[0], f"### DNS: {len(records)}")
            self.assertNotIn("<details", "\n".join(lines))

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
        self.assertIn("Reputation (Review): 2000", text.split("</details>")[1])
        self.assertIn("Showing 500 of 2000", text)
        self.assertNotIn("a|`", text)
        self.assertIn("`-2`", text)
        self.assertLess(len(text.encode()), 115 * 1024)

    def render_detections(self, events, **settings):
        summary = self.path / "summary"
        outputs = self.path / "outputs"
        summary.write_text("")
        outputs.write_text("")
        with (self.path / "detection_events.json").open("w") as stream:
            for event in events:
                print(json.dumps(event), file=stream)
        env = {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(outputs), **settings}
        with patch.dict(os.environ, env, clear=True):
            report.summary(self.path)
        return summary.read_text(), outputs.read_text()

    def test_detection_context_keeps_distinct_processes_and_paths(self):
        fields = {
            "proc.name": "<NA>",
            "proc.exepath": "/usr/bin/git",
            "proc.pname": "MainThread",
            "fd.name": "/work/a",
            "evt.is_open_read": "false",
            "evt.is_open_write": True,
            "proc.cmdline": "private-canary",
            "proc.env": "private-canary",
            "evt.buffer": "private-canary",
        }
        event = {
            "rule": "Control file",
            "time": "12:01",
            "output": "private-canary",
            "output_fields": fields,
        }
        other = {**fields, "proc.name": "worker", "evt.is_open_read": "true"}
        events = [
            event,
            {**event, "time": "12:02"},
            {**event, "output_fields": {**fields, "fd.name": "/work/b|\n`"}},
            {**event, "output_fields": other},
            {"rule": "Unknown"},
        ]
        text, outputs = self.render_detections(events, DETECTION_CONTEXT="true")
        self.assertIn("detection-count=5", outputs)
        self.assertIn("Detection Events by rule: 2", text)
        self.assertIn("`Control file` | `4`", text)
        self.assertIn("<summary><strong>Detection contexts: 4</strong></summary>", text)
        self.assertIn("`2` | `12:01` | `Control file` | `git`", text)
        self.assertIn("`/usr/bin/git` | `MainThread` | `/work/a` | `write`", text)
        self.assertIn("`/work/b\u00a6 '`", text)
        self.assertIn("`worker`", text)
        self.assertIn("`read+write`", text)
        self.assertNotIn("private-canary", text)
        self.assertNotIn("12:02", text)

    def test_detection_context_is_opt_in_and_respects_counts_only(self):
        fields = {"proc.name": "worker", "proc.exepath": "/bin/worker", "fd.name": "/secret"}
        events = [{"rule": "Access", "output_fields": fields}]
        default, outputs = self.render_detections(events)
        self.assertIn("`worker`", default)
        counts, other = self.render_detections(
            events, DETECTION_CONTEXT="true", REPORT_DETAILS="false"
        )
        self.assertEqual(outputs, other)
        self.assertNotIn("worker", counts)
        for text in (default, counts):
            self.assertIn("`Access` | `1`", text)
            self.assertNotIn("Detection contexts", text)
            self.assertNotIn("/bin/worker", text)
            self.assertNotIn("/secret", text)

    def test_context_limit_does_not_change_totals(self):
        events = [
            {"rule": "Read", "output_fields": {"fd.name": path}}
            for path in ("/a", "/b", "/c", "/a")
        ]
        with patch.object(report, "MAX_ROWS", 2):
            text, outputs = self.render_detections(events, DETECTION_CONTEXT="true")
        self.assertIn("detection-count=4", outputs)
        self.assertIn("Detection contexts: 2", text)
        self.assertIn("context limit: 1", text)
        self.assertIn("`2` | — | `Read`", text)
        self.assertNotIn("/c", text)
