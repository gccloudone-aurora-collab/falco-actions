"""Regression tests for private, same-job SCAP replay."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REF = "test/image@sha256:" + "a" * 64


class RecordingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.recording = self.root / "gbs.123456789abc"
        self.recording.mkdir(mode=0o700)
        (self.recording / "capture.scap").write_text("private-canary")
        (self.recording / "ready").write_text(REF)
        self.evidence = self.recording / "evidence.jsonl"
        rows = [
            {
                "process": {
                    "proc.name": "curl",
                    "proc.exepath": "/usr/bin/env",
                    "proc.cmdline": "private-canary",
                }
            },
            {"file": {"fd.name": "/tmp/marker", "proc.name": "touch"}},
            {"connection": {"fd.sip": "1.1.1.1", "fd.sport": 443, "proc.name": "curl"}},
            {"dns": {"domain": "example.com"}},
            {"container": {"container.id": "0d0e4fc6e60b", "container.name": "worker"}},
            {"container": {"container.id": "0d0e4fc6e60b", "container.image.tag": "v1"}},
        ]
        with self.evidence.open("w") as out:
            for row in [{"schema": 1}, *rows, {"complete": len(rows)}]:
                print(json.dumps(row), file=out)
        sudo = self.root / "sudo"
        sudo.write_text("#!/bin/bash\n[[ $1 == chown ]]\n")
        sudo.chmod(0o700)
        docker = self.root / "docker"
        docker.write_text("""#!/usr/bin/env bash
echo "$@" >> "$RUNNER_TEMP/calls"
if [[ "$1" == inspect ]]; then
    case "$3" in
        *Running*) echo true ;;
        *Image*) echo "$IMAGE" ;;
        *ExitCode*) echo "${STATUS:-0}" ;;
    esac
elif [[ "$1" == container && "$2" == inspect ]]; then
    echo '["0d0e4fc6e60b0000000000000000000000000000000000000000000000000000","/worker","org/image:v1",""]'
elif [[ "$1" == run ]]; then
    echo private-canary >&2
    if [[ "$FAIL" == true ]]; then exit 1; fi
    if [[ "$*" == *"--entrypoint falco"* ]]; then
        echo '{"rule":"Example","output":"private-canary"}' > "$RECORDING/detection_events.json"
        echo '{"rule":"Example","output_fields":{"value":"private-canary"}}' >> "$RECORDING/detection_events.json"
    else
        exit 42
    fi
fi
""")
        docker.chmod(0o700)
        self.env = dict(
            os.environ,
            PATH=f"{self.root}:{os.environ['PATH']}",
            RUNNER_TEMP=str(self.root),
            GBS_RECORDING=str(self.recording),
            STATE_recording=str(self.recording),
            GITHUB_OUTPUT=str(self.root / "output"),
            GITHUB_STEP_SUMMARY=str(self.root / "summary"),
            ACTION_PATH=str(ROOT / "analyze"),
            GITHUB_ACTION_PATH=str(ROOT / "analyze"),
            IMAGE=REF,
            CAPTURE_VERSION=REF.split("@")[1],
            CAPTURE_LOG_LEVEL="warning",
            REQUESTED_REF="",
            DETECTOR_IMAGE="test/image",
            DETECTOR_VERSION=REF.split("@")[1],
            DETECTOR_LOG_LEVEL="info",
            DETECTOR_PRIORITY="debug",
            FILTERS_CONFIG="src/filters.config",
            DEFAULT_CI_CD_RULES="true",
            CUSTOM_RULE_FILE="",
            VERBOSE="true",
            EXTRACT_CONNECTIONS="true",
            EXTRACT_DNS="true",
            EXTRACT_HASHES="true",
            REPORT_DETAILS="true",
            EXTRACT_CONTAINERS="true",
            EXTRACT_WRITTEN_FILES="true",
            EXTRACT_PROCESSES="true",
            REPUTATION_API_KEY="",
        )

    def analyze(self, **extra):
        result = subprocess.run(
            ["bash", ROOT / "analyze/src/analyze.sh"],
            env={**self.env, **extra},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotIn("private-canary", result.stdout + result.stderr)
        return result

    def stop(self, **extra):
        (self.recording / "ready").unlink()
        return subprocess.run(
            ["bash", ROOT / "stop/stop.sh"],
            env={**self.env, "GITHUB_ACTION_PATH": str(ROOT / "stop"), **extra},
            capture_output=True,
            text=True,
            check=False,
        )

    def test_stop_and_analyze_read_scap_only_with_falco(self):
        stopped = self.stop()
        self.assertEqual(stopped.returncode, 0, stopped.stdout + stopped.stderr)
        result = self.analyze()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.recording.exists())
        self.assertEqual((self.root / "output").read_text(), "capture-count=1\ndetection-count=2\n")
        report = (self.root / "summary").read_text()
        self.assertEqual(report.count("<details>"), 7)
        self.assertEqual(report.count("</details>"), 7)
        for section in report.split("<details>")[1:]:
            body, remainder = section.split("</details>")
            self.assertTrue(body.startswith("\n<summary>"))
            self.assertIn("</summary>\n\n| ", body)
            self.assertTrue(body.endswith("|\n\n"))
            self.assertNotIn("| ", remainder)
        for value in (
            "Example",
            "curl",
            "/tmp/marker",
            "1.1.1.1",
            "443",
            "example.com",
            "Containers: 1",
            "worker",
            "org/image",
            "`v1`",
            "Executable Hashes: 1",
        ):
            self.assertIn(value, report)
        calls = (self.root / "calls").read_text()
        self.assertEqual(calls.count("capture.scap:ro"), 1)
        self.assertEqual(calls.count("--entrypoint falco"), 1)
        self.assertIn("engine.kind=replay", calls)
        self.assertNotIn("--entrypoint strato", calls)
        self.assertIn("Processes: 1", report)
        self.assertNotIn("private-canary", report)
        self.assertNotEqual(self.analyze().returncode, 0)

    def test_counts_only_suppresses_indicator_details(self):
        self.assertEqual(self.analyze(REPORT_DETAILS="false").returncode, 0)
        report = (self.root / "summary").read_text()
        self.assertIn("Legacy network observations (groups): 1", report)
        for value in ("1.1.1.1", "curl", "/tmp/marker", "example.com", "worker"):
            self.assertNotIn(value, report)

    def test_hashing_without_process_report(self):
        self.assertEqual(self.analyze(EXTRACT_PROCESSES="false").returncode, 0)
        report = (self.root / "summary").read_text()
        self.assertNotIn("Processes:", report)
        self.assertIn("Executable Hashes: 1", report)

    def test_interrupted_capture_does_not_seal_evidence(self):
        self.assertNotEqual(self.stop(STATUS="137").returncode, 0)
        self.assertFalse(self.recording.exists())

    def test_empty_evidence_fails_without_reopening_scap(self):
        self.evidence.write_bytes(b"")
        stopped = self.stop()
        self.assertNotEqual(stopped.returncode, 0)
        self.assertIn("Incomplete capture evidence", stopped.stdout)
        self.assertFalse(self.recording.exists())
        self.assertNotIn("capture.scap", (self.root / "calls").read_text())

    def test_truncated_evidence_cannot_trigger_a_second_pass(self):
        self.evidence.write_text('{"schema":1}\n')
        self.assertNotEqual(self.stop().returncode, 0)
        self.assertFalse(self.recording.exists())
        self.assertNotIn("--entrypoint strato", (self.root / "calls").read_text())

    def test_mismatched_capture_ref(self):
        self.assertNotEqual(self.analyze(REQUESTED_REF="wrong").returncode, 0)
        self.assertFalse(self.recording.exists())

    def test_replay_error_removes_evidence(self):
        self.assertNotEqual(self.analyze(FAIL="true").returncode, 0)
        self.assertFalse(self.recording.exists())
        self.assertFalse((self.root / "output").exists())

    def test_missing_or_invalid_state_cannot_consume_another_directory(self):
        for value in ("", str(self.root), str(self.root / "../gbs.123456789abc")):
            self.assertNotEqual(self.analyze(GBS_RECORDING=value).returncode, 0)
        self.assertTrue(self.recording.exists())

    def test_unstopped_capture_fails_closed(self):
        (self.recording / "ready").unlink()
        self.assertNotEqual(self.analyze().returncode, 0)
        self.assertFalse(self.recording.exists())

    def test_post_cleanup_when_replay_is_skipped(self):
        for _ in range(2):
            subprocess.run(["node", ROOT / "start/cleanup.js"], env=self.env, check=True)
        self.assertFalse(self.recording.exists())

    def test_legacy_mode_cannot_silently_start_capture(self):
        result = subprocess.run(
            ["node", ROOT / "start/start.js"],
            env={**self.env, "INPUT_MODE": "live"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GBS v3 removed mode", result.stderr)
        self.assertFalse((self.root / "calls").exists())

    def test_actions_do_not_transfer_artifacts(self):
        for action in ("start", "stop", "analyze"):
            manifest = (ROOT / action / "action.yaml").read_text()
            self.assertNotIn("  mode:", manifest)
            self.assertNotIn("upload-artifact", manifest)
            self.assertNotIn("download-artifact", manifest)
            self.assertNotIn("artifact-prefix", manifest)
