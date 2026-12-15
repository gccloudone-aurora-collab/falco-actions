"""Regression tests for private, same-job SCAP replay."""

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
        docker = self.root / "docker"
        docker.write_text("""#!/usr/bin/env bash
if [[ "$1" == run ]]; then
    echo private-canary >&2
    if [[ "$FAIL" == true ]]; then exit 1; fi
    if [[ "$*" == *"--entrypoint falco"* ]]; then
        echo '{"rule":"Example","output":"private-canary"}' > "$RECORDING/detection_events.json"
        echo '{"rule":"Example","output_fields":{"value":"private-canary"}}' >> "$RECORDING/detection_events.json"
    else
        echo '[{"_source":{"layers":{"proc.name":["private-canary"]}}}]'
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
            CAPTURE_IMAGE="test/image",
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
            EXTRACT_CONNECTIONS="false",
            EXTRACT_DNS="false",
            EXTRACT_HASHES="true",
            EXTRACT_CHISELS="false",
            EXTRACT_CONTAINERS="false",
            EXTRACT_WRITTEN_FILES="false",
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

    def test_replay_only_publishes_counts(self):
        result = self.analyze()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.recording.exists())
        self.assertEqual((self.root / "output").read_text(), "capture-count=1\ndetection-count=2\n")
        report = (self.root / "summary").read_text()
        self.assertIn("Example", report)
        self.assertIn("Processes: 1", report)
        self.assertNotIn("private-canary", report)
        self.assertNotEqual(self.analyze().returncode, 0)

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

    def test_actions_do_not_transfer_artifacts(self):
        for action in ("start", "stop", "analyze"):
            manifest = (ROOT / action / "action.yaml").read_text()
            self.assertNotIn("upload-artifact", manifest)
            self.assertNotIn("download-artifact", manifest)
            self.assertNotIn("artifact-prefix", manifest)
