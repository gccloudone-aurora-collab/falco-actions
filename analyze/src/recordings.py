"""Select exact workflow artifacts and combine evidence from independent SCAP replays."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

OUTPUT = Path("/tmp")
EVENTS = "detection_events.json"
EVIDENCE = (
    EVENTS,
    "outbound.txt",
    "files_written.txt",
    "proc.txt",
    "dns_extract_json.txt",
    "containers.txt",
)


def select(prefix, prefixes, hashes):
    if prefix:
        raise ValueError("Use either artifact-prefix or artifact-prefixes")
    names = [line.strip() for line in prefixes.splitlines() if line.strip()]
    if not names or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", p) for p in names):
        raise ValueError("Supply one valid artifact prefix per line")
    if len(set(names)) != len(names):
        raise ValueError("Duplicate artifact prefix")
    suffixes = ("capture", "hashes") if hashes else ("capture",)
    artifacts = [p + suffix for p in names for suffix in suffixes]
    pattern = "{" + ",".join(artifacts) + "}" if len(artifacts) > 1 else artifacts[0]
    return names, pattern


def prepare(root, names, hashes):
    # Only stage expected inputs. Never treat downloaded files as detector output.
    for name in names:
        capture = root / (name + "capture") / "capture.scap"
        if not capture.is_file() or not capture.stat().st_size:
            raise ValueError(f"Missing or empty capture for {name}")
        if hashes and not (root / (name + "hashes") / "hashes.txt").is_file():
            raise ValueError(f"Missing hashes for {name}")


def append_rows(source, destination, artifact):
    count = 0
    with source.open() as rows, destination.open("a") as stream:
        for line in rows:
            if line.strip():
                row = json.loads(line)
                row["capture"] = artifact
                print(json.dumps(row), file=stream)
                count += 1
    return count


def replay(directory):
    subprocess.run(
        ["bash", str(Path(__file__).with_name("replay.sh"))],
        env={**os.environ, "RECORDING": str(directory)},
        check=True,
    )


def analyze(root, names, hashes, output):
    prepare(root, names, hashes)
    files = EVIDENCE + (("hashes.txt",) if hashes else ())
    for filename in files:
        (output / filename).write_text("")
    total = 0
    table = ["## Recordings", "", "| Artifact | Detections |", "| --- | ---: |"]
    for name in names:
        artifact = name + "capture"
        print(f"Replaying {artifact}", flush=True)
        directory = Path(tempfile.mkdtemp(dir=root))
        (root / artifact / "capture.scap").rename(directory / "capture.scap")
        if hashes:
            (root / (name + "hashes") / "hashes.txt").rename(directory / "hashes.txt")
        replay(directory)
        count = 0
        for filename in files:
            source = directory / filename
            if source.is_file():
                rows = append_rows(source, output / filename, artifact)
                if filename == EVENTS:
                    count = rows
        table.append(f"| `{artifact}` | {count} |")
        total += count
    table.append(f"| **Total** | **{total}** |")
    (output / "recordings.md").write_text("\n".join(table) + "\n\n")
    return total


def main():
    hashes = os.environ["EXTRACT_HASHES"] == "true"
    with open(os.environ["GITHUB_OUTPUT"], "a") as outputs:
        if sys.argv[1] == "select":
            if os.environ["PREFIXES"]:
                names, pattern = select(os.environ["PREFIX"], os.environ["PREFIXES"], hashes)
                root = Path(tempfile.mkdtemp(prefix="gbs-", dir=OUTPUT))
                (root / "prefixes.json").write_text(json.dumps(names))
                print(f"directory={root}", file=outputs)
                print(f"pattern={pattern}", file=outputs)
            return

        subprocess.run(
            [
                "sudo",
                "rm",
                "-f",
                str(OUTPUT / EVENTS),
                "/tmp/report_output.md",
                "/tmp/recordings.md",
            ],
            check=True,
        )
        if os.environ["RECORDINGS"]:
            root = Path(os.environ["RECORDINGS"])
            names = json.loads((root / "prefixes.json").read_text())
            artifacts = root / "artifacts"
            # download-artifact extracts a single match directly into the target.
            if len(names) == 1 and not hashes and (artifacts / "capture.scap").is_file():
                target = artifacts / (names[0] + "capture")
                target.mkdir()
                (artifacts / "capture.scap").rename(target / "capture.scap")
            total = analyze(artifacts, names, hashes, OUTPUT)
            size = len(names)
        else:
            replay(OUTPUT)
            size = 1
            total = 0
            # Falco can omit the file when no rules match.
            if (OUTPUT / EVENTS).exists():
                with (OUTPUT / EVENTS).open() as events:
                    for line in events:
                        if line.strip():
                            json.loads(line)
                            total += 1
        print(f"capture-count={size}", file=outputs)
        print(f"detection-count={total}", file=outputs)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(f"::error::{error}")
