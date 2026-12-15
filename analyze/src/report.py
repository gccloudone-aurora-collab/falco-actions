"""Render selected metadata only. Raw event messages and payloads stay private."""

import hashlib
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

# A separate byte budget keeps large file lists from crowding out other sections.
TABLE_BYTES = 110 * 1024
MAX_ROWS = 500
SECTIONS = {
    "outbound.txt": (
        "Contacted IPs",
        "EXTRACT_CONNECTIONS",
        ("fd.sip", "fd.sport", "proc.name", "proc.exepath", "user.name"),
    ),
    "dns_extract_json.txt": ("Contacted DNS Domains", "EXTRACT_DNS", ("domain",)),
    "containers.txt": (
        "Containers",
        "EXTRACT_CONTAINERS",
        ("container.id", "container.name", "container.image.repository", "container.image.tag"),
    ),
    "proc.txt": (
        "Processes",
        "EXTRACT_PROCESSES",
        ("proc.name", "proc.exepath", "proc.aname.1", "proc.aexepath.1", "user.name"),
    ),
    "files_written.txt": (
        "Written Files",
        "EXTRACT_WRITTEN_FILES",
        ("fd.name", "proc.name", "proc.exepath", "proc.aexepath.1", "user.name"),
    ),
    "hashes.txt": ("Executable Hashes", "EXTRACT_HASHES", ("proc.exepath", "sha256")),
}
VERDICTS = ("Suspicious", "Review", "No detections", "Unknown", "Skipped")
REPUTATION = ("reputation", "Community score", "Malicious engines", "Suspicious engines")


def rows(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing or invalid evidence file")
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def hashes(directory):
    paths = {row["proc.exepath"] for row in rows(directory / "proc.txt") if row.get("proc.exepath")}
    with (directory / "hashes.txt").open("x", encoding="utf-8") as output:
        for name in sorted(paths):
            if not os.path.isabs(name):
                continue
            try:
                path = Path(name)
                if not path.is_file() or not os.access(path, os.X_OK):
                    continue
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for block in iter(lambda: stream.read(65536), b""):
                        digest.update(block)
                print(json.dumps({"proc.exepath": name, "sha256": digest.hexdigest()}), file=output)
            except OSError:
                continue  # Short-lived executables may disappear before replay.


def cell(value):
    if value is None or value == "":
        return "—"
    # Code spans prevent links, mentions and HTML. Exclude their delimiters and controls.
    text = str(value)
    text = text[:255] + "…" if len(text) > 256 else text
    text = "".join(c if c.isprintable() else " " for c in text)
    text = text.replace("|", "¦").replace("`", "'")
    return f"`{text}`"


def section(title, columns, records, detailed):
    table = ["| " + " | ".join(columns) + " |", "|" + " --- |" * len(columns)]
    count = shown = size = 0
    verdicts: Counter[str] = Counter()
    for row in records:
        count += 1
        if "reputation" in columns:
            verdicts[row["reputation"]] += 1
        if not detailed or shown >= MAX_ROWS or size >= TABLE_BYTES:
            continue
        line = "| " + " | ".join(cell(row.get(key)) for key in columns) + " |"
        size += len(line.encode()) + 1
        if size <= TABLE_BYTES:
            table.append(line)
            shown += 1
    lines = [f"### {title}: {count}", ""]
    for verdict in VERDICTS:
        if verdicts[verdict]:
            lines.append(f"- Reputation ({verdict}): {verdicts[verdict]}")
    if detailed and count:
        lines.extend(["", *table])
        if count > shown:
            lines.extend(["", f"Showing {shown} of {count} rows."])
    return [*lines, ""]


def summary(directory):
    counts: Counter[str] = Counter()
    samples = {}
    for event in rows(directory / "detection_events.json"):
        rule = event["rule"]
        if not re.fullmatch(r"[A-Za-z0-9 _().:/-]{1,120}", rule):
            rule = "Other rules"
        counts[rule] += 1
        if rule not in samples:
            fields = event.get("output_fields") or {}
            samples[rule] = {
                "Priority": event.get("priority"),
                "First event": event.get("time"),
                "Process": fields.get("proc.name"),
            }

    total = sum(counts.values())
    detailed = os.environ.get("REPORT_DETAILS", "true") == "true"
    lines = ["## Ghost-Based Sensors", "", f"**Detections:** {total}", ""]
    findings = (
        {"Rule": rule, "Events": count, **samples[rule]} for rule, count in counts.most_common()
    )
    columns: tuple[str, ...] = ("Rule", "Events")
    if detailed:
        columns += ("Priority", "First event", "Process")
    lines.extend(section("Detection Events by rule", columns, findings, True))
    for filename, (title, enabled, fields) in SECTIONS.items():
        if os.getenv(enabled) != "true":
            continue
        columns = fields
        path = directory / filename
        enriched = directory / "reputation" / filename
        if enriched.exists():
            path = enriched
            columns += REPUTATION
        lines.extend(section(title, columns, rows(path), detailed))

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
