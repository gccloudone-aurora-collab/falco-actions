"""Publish only rule names, counts and fixed labels. Never render raw event fields."""

import hashlib
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

EVIDENCE = {
    "proc.txt": "Processes",
    "files_written.txt": "Written files",
    "containers.txt": "Containers",
    "outbound.txt": "Connections",
    "dns_extract_json.txt": "DNS names",
    "hashes.txt": "Executable hashes",
}


def rows(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def hashes(directory):
    paths = {row.get("proc.exepath") for row in rows(directory / "proc.txt")}
    with (directory / "hashes.txt").open("x", encoding="utf-8") as output:
        for name in paths:
            if not name or not os.path.isabs(name):
                continue
            try:
                path = Path(name)
                if not path.is_file() or not os.access(path, os.X_OK):
                    continue
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for block in iter(lambda: stream.read(65536), b""):
                        digest.update(block)
                print(json.dumps({"sha256": digest.hexdigest()}), file=output)
            except OSError:
                continue  # Short-lived executables may disappear before replay.


def summary(directory):
    counts: Counter[str] = Counter()
    for event in rows(directory / "detection_events.json"):
        rule = event["rule"]
        if not re.fullmatch(r"[A-Za-z0-9 _().:/-]{1,120}", rule):
            rule = "Other rules"
        counts[rule] += 1

    total = sum(counts.values())
    lines = ["## Ghost-Based Sensors", "", f"**Detections:** {total}", ""]
    for rule, count in counts.most_common(100):
        lines.append(f"- `{rule}`: {count}")
    if len(counts) > 100:
        lines.append("- Only the 100 most frequent rules are listed.")
    lines.extend(["", "### Evidence counts", ""])
    verdicts: Counter[str] = Counter()
    for filename, label in EVIDENCE.items():
        path = directory / filename
        if path.exists() and (filename != "proc.txt" or os.getenv("EXTRACT_PROCESSES") == "true"):
            lines.append(f"- {label}: {sum(1 for _ in rows(path))}")
        enriched = directory / "reputation" / filename
        if enriched.exists():
            verdicts.update(row["reputation"] for row in rows(enriched))
    for verdict in ("Suspicious", "Review", "No detections", "Unknown", "Skipped"):
        if verdicts[verdict]:
            lines.append(f"- Reputation ({verdict}): {verdicts[verdict]}")

    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as report:
        print("\n".join(lines), file=report)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
        print(f"capture-count=1\ndetection-count={total}", file=outputs)


if __name__ == "__main__":
    root = Path(os.environ["RECORDING"])
    if sys.argv[1] == "hashes":
        hashes(root)
    else:
        summary(root)
