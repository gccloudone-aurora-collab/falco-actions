import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyze.src import recordings


class RecordingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.names = ["one-", "two-", "three-"]
        for name in self.names:
            for suffix, filename in (("capture", "capture.scap"), ("hashes", "hashes.txt")):
                folder = self.root / (name + suffix)
                folder.mkdir()
                (folder / filename).write_text(json.dumps({"name": name}))

    def test_selection(self):
        names, pattern = recordings.select("", "one-\n two-\n", True)
        self.assertEqual(names, self.names[:2])
        self.assertEqual(pattern, "{one-capture,one-hashes,two-capture,two-hashes}")
        for prefix, prefixes in (("a", "b"), ("", " "), ("", "a\na"), ("", "../"), ("", "*")):
            with self.assertRaises(ValueError):
                recordings.select(prefix, prefixes, False)

    @patch.object(recordings, "replay")
    def test_incomplete_set(self, replay):
        for path in ("two-hashes/hashes.txt", "three-capture/capture.scap"):
            (self.root / path).unlink()
            with self.assertRaises(ValueError):
                recordings.analyze(self.root, self.names, "hashes" in path, self.root)
        replay.assert_not_called()

    @patch.object(recordings, "replay")
    def test_combined_report(self, replay):
        def simulate(directory):
            name = json.loads((directory / "capture.scap").read_text())["name"]
            count = self.names.index(name)
            if count:
                (directory / recordings.EVENTS).write_text('{"rule":"test"}\n' * count)
            (directory / "proc.txt").write_text('{"proc.name":"test"}')

        replay.side_effect = simulate
        (self.root / "one-capture" / recordings.EVENTS).write_text("unexpected evidence")
        self.assertEqual(recordings.analyze(self.root, self.names, True, self.root), 3)
        self.assertEqual(replay.call_count, 3)
        self.assertIn("| `one-capture` | 0 |", (self.root / "recordings.md").read_text())
        events = (self.root / recordings.EVENTS).read_text().splitlines()
        self.assertEqual(
            [json.loads(line)["capture"] for line in events],
            ["two-capture", "three-capture", "three-capture"],
        )
        for filename in ("proc.txt", "hashes.txt"):
            rows = (self.root / filename).read_text().splitlines()
            self.assertEqual(
                [json.loads(row)["capture"] for row in rows],
                [name + "capture" for name in self.names],
            )

    @patch.object(recordings, "replay", side_effect=RuntimeError)
    def test_failed_replay(self, _replay):
        with self.assertRaises(RuntimeError):
            recordings.analyze(self.root, self.names, False, self.root)
        self.assertFalse((self.root / "recordings.md").exists())
