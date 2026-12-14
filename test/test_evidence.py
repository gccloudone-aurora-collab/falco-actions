import importlib.util
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("dns_domains", ROOT / "common/dns_domains.py")
if spec is None or spec.loader is None:
    raise ImportError("Cannot load DNS parser")
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)


class EvidenceTests(unittest.TestCase):
    def test_selected_fields_preserve_escaped_values_and_missing_fields(self):
        values = {"proc.exepath": ['/tmp/a "quoted"\\file'], "user.name": ["runner"]}
        result = subprocess.run(
            [
                "python3",
                str(ROOT / "common/normalize_evidence.py"),
                "%proc.exepath,%user.name,%fd.name",
            ],
            input=json.dumps([{"_source": {"layers": values}}]),
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(
            json.loads(result.stdout),
            {"proc.exepath": '/tmp/a "quoted"\\file', "user.name": "runner"},
        )

    def test_container_report_preserves_ids_and_merges_partial_metadata(self):
        replay = (ROOT / "analyze/src/replay.sh").read_text()
        _, marker, value = replay.partition('CONTAINER_OUTPUT="')
        self.assertTrue(marker, "Missing CONTAINER_OUTPUT in replay.sh")
        fields = value.split('"', 1)[0]
        layers = [
            {},
            {"container.id": ["host"]},
            {"container.id": ["abc"], "container.name": ["sensor"]},
            {"container.id": "abc", "container.image.repository": ["example/image"]},
            {"container.id": ["abc"], "container.name": ["<NA>"], "container.image.tag": []},
            {"container.id": ["def"]},
        ]
        result = subprocess.run(
            ["python3", str(ROOT / "common/normalize_evidence.py"), fields],
            input=json.dumps([{"_source": {"layers": item}} for item in layers]),
            text=True,
            capture_output=True,
            check=True,
        )
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "containers.txt"
            evidence.write_text(result.stdout)
            report = subprocess.run(
                ["python3", str(ROOT / "analyze/src/json_to_md.py"), str(evidence)],
                text=True,
                capture_output=True,
                check=True,
            )
        self.assertEqual(
            report.stdout.splitlines(),
            [
                "| container.id | container.name | container.image.repository | container.image.tag |",
                "| --- | --- | --- | --- |",
                "| abc | sensor | example/image | N/A |",
                "| def | N/A | N/A | N/A |",
            ],
        )

    def test_missing_selected_fields_do_not_generate_empty_rows(self):
        result = subprocess.run(
            ["python3", str(ROOT / "common/normalize_evidence.py"), "%proc.name"],
            input=json.dumps([{"_source": {"layers": {}}}]),
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(result.stdout, "")

    def test_empty_evidence_is_valid(self):
        result = subprocess.run(
            ["python3", str(ROOT / "common/normalize_evidence.py"), "%proc.exepath"],
            input="[]",
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(result.stdout, "")

    def test_malformed_evidence_fails(self):
        result = subprocess.run(
            ["python3", str(ROOT / "common/normalize_evidence.py"), "%proc.exepath"],
            check=False,
            input="diagnostic text",
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)

    def test_dns_question_and_compressed_name(self):
        header = struct.pack("!6H", 123, 0x100, 2, 0, 0, 0)
        packet = header + b"\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01"
        self.assertEqual(dns.question_names(packet), ["example.com", "example.com"])
        with self.assertRaises(ValueError):
            dns.question_names(header + b"\xc0\x0c")

    def test_replay_passes_filter_as_one_argument_and_propagates_failure(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            folder = Path(directory)
            docker = folder / "docker"
            docker.write_text("""#!/usr/bin/env python3
import json, os, sys
with open(os.environ['ARGS_FILE'], 'w') as f: json.dump(sys.argv[1:], f)
if os.environ.get('FAIL_DOCKER'): sys.exit(1)
print('[{"_source":{"layers":{"proc.name":["touch"]}}}]')
""")
            docker.chmod(0o755)
            import os

            env = dict(
                os.environ,
                PATH=f"{folder}:{os.environ['PATH']}",
                CAPTURE_IMAGE_REF="sha256:" + "a" * 64,
                ARGS_FILE=str(folder / "args.json"),
            )
            filter_text = 'proc.name == "touch" and not (proc.name == "$(false)")'
            command = [
                "bash",
                str(ROOT / "common/extract_evidence.sh"),
                "filter",
                "/tmp/capture.scap",
                filter_text,
                "%proc.name",
                str(folder / "output"),
            ]
            subprocess.run(command, env=env, check=True)
            args = json.loads((folder / "args.json").read_text())
            self.assertEqual(args[args.index("-Y") + 1], filter_text)
            self.assertIn("--read-only", args)
            self.assertEqual(json.loads((folder / "output").read_text()), {"proc.name": "touch"})
            self.assertNotEqual(
                subprocess.run(command, check=False, env=dict(env, FAIL_DOCKER="1")).returncode, 0
            )


if __name__ == "__main__":
    unittest.main()
