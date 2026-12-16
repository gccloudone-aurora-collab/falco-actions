"""Render selected metadata only. Raw event messages and payloads stay private."""

import hashlib
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path

# A separate byte budget keeps large file lists from crowding out other sections.
TABLE_BYTES = 110 * 1024
MAX_ROWS = 500
SECTIONS = {
    "outbound.txt": (
        "Outbound network observations (groups)",
        "EXTRACT_CONNECTIONS",
        (
            "fd.sip",
            "fd.sport",
            "dns.domain",
            "fd.l4proto",
            "result",
            "evt.type",
            "evt.rawres",
            "proc.pid",
            "proc.name",
            "proc.exepath",
            "user.name",
            "observations",
            "First seen (UTC)",
            "Last seen (UTC)",
        ),
    ),
    "dns_extract_json.txt": (
        "DNS response observations (groups)",
        "EXTRACT_DNS",
        (
            "domain",
            "answer",
            "ttl",
            "fd.sip",
            "fd.sport",
            "proc.pid",
            "proc.name",
            "proc.exepath",
            "user.name",
            "observations",
            "First seen (UTC)",
            "Last seen (UTC)",
        ),
    ),
    "containers.txt": (
        "Containers",
        "EXTRACT_CONTAINERS",
        (
            "container.id",
            "container.name",
            "container.image.repository",
            "container.image.tag",
            "container.image.digest",
        ),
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
    label = f"{title}: {count}"
    if detailed and count:
        lines = ["<details>", f"<summary><strong>{label}</strong></summary>", "", *table]
        lines.extend(["", "</details>", ""])
        if count > shown:
            lines.extend([f"Showing {shown} of {count} rows.", ""])
    else:
        lines = [f"### {label}", ""]
    for verdict in VERDICTS:
        if verdicts[verdict]:
            lines.append(f"- Reputation ({verdict}): {verdicts[verdict]}")
    return [*lines, ""]


def utc_time(value):
    if type(value) is not int:
        return None
    seconds, nanos = divmod(value, 1_000_000_000)
    date = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return f"{date:%Y-%m-%d %H:%M:%S}.{nanos:09d}Z"


def network_rows(path, protocol=None):
    for row in rows(path):
        if protocol == "legacy":
            if row.get("fd.l4proto") in ("tcp", "udp"):
                continue
        elif protocol and row.get("fd.l4proto") != protocol:
            continue
        row["First seen (UTC)"] = utc_time(row.get("first_seen_ns"))
        row["Last seen (UTC)"] = utc_time(row.get("last_seen_ns"))
        yield row


def metadata(fields, key):
    value = fields.get(key)
    if not isinstance(value, str) or value in ("", "<NA>", "N/A"):
        return None
    return value


def process_name(fields):
    executable = metadata(fields, "proc.exepath")
    return metadata(fields, "proc.name") or (os.path.basename(executable) if executable else None)


def access_mode(fields):
    # Falco can encode flags as JSON booleans or strings. Missing flags are unknown.
    modes = []
    for mode in ("read", "write"):
        flag = fields.get(f"evt.is_open_{mode}")
        if str(flag).lower() in ("true", "1"):
            modes.append(mode)
    return "+".join(modes) or metadata(fields, "evt.type")


def detection_key(rule, fields):
    # Only include explicit output fields. Never parse the free-form Falco message.
    path = metadata(fields, "fd.name")
    return (
        rule,
        process_name(fields),
        metadata(fields, "proc.exepath"),
        metadata(fields, "proc.pname") or metadata(fields, "proc.aname[1]"),
        path if path and path.startswith("/") else None,
        access_mode(fields),
    )


def summary(directory):
    detailed = os.environ.get("REPORT_DETAILS", "true") == "true"
    show_context = detailed and os.getenv("DETECTION_CONTEXT") == "true"
    contexts: Counter[tuple] = Counter()
    first_seen: dict[tuple, str | None] = {}
    omitted = 0
    counts: Counter[str] = Counter()
    samples = {}
    for event in rows(directory / "detection_events.json"):
        rule = event["rule"]
        if not re.fullmatch(r"[A-Za-z0-9 _().:/-]{1,120}", rule):
            rule = "Other rules"
        counts[rule] += 1
        fields = event.get("output_fields")
        if not isinstance(fields, dict):
            fields = {}
        if show_context:
            key = detection_key(rule, fields)
            if key in contexts or len(contexts) < MAX_ROWS:
                contexts[key] += 1
                first_seen.setdefault(key, event.get("time"))
            else:
                omitted += 1
        if rule not in samples:
            samples[rule] = {
                "Priority": event.get("priority"),
                "First event": event.get("time"),
                "First process": process_name(fields),
            }

    total = sum(counts.values())
    lines = ["## Ghost-Based Sensors", "", f"**Detections:** {total}", ""]
    findings = (
        {"Rule": rule, "Events": count, **samples[rule]} for rule, count in counts.most_common()
    )
    columns: tuple[str, ...] = ("Rule", "Events")
    if detailed:
        columns += ("Priority", "First event", "First process")
    lines.extend(section("Detection Events by rule", columns, findings, True))
    if show_context and total:
        labels = ("Rule", "Process", "Executable", "Parent", "File", "Access")
        breakdown = (
            {"Events": count, "First event": first_seen[key], **dict(zip(labels, key, strict=True))}
            for key, count in contexts.most_common()
        )
        headers = ("Events", "First event", *labels)
        lines.extend(section("Detection contexts", headers, breakdown, True))
        if omitted:
            lines.extend(
                [f"Events counted only in rule totals due to context limit: {omitted}", ""]
            )

    for filename, (title, enabled, fields) in SECTIONS.items():
        if os.getenv(enabled) != "true":
            continue
        columns = fields
        path = directory / filename
        enriched = directory / "reputation" / filename
        if enriched.exists():
            path = enriched
            columns += REPUTATION
        if filename == "outbound.txt":
            lines.extend(
                [
                    "Network counts are groups of distinct observations, not unique IPs. "
                    "Success means the syscall succeeded, not that application data was transferred. "
                    "Pending is not an established connection. DNS names are capture-time associations, "
                    "not verified service identities.",
                    "",
                ]
            )
            for protocol, label in (
                ("tcp", "Outbound TCP connection observations (groups)"),
                ("udp", "Outbound UDP observations (groups)"),
                ("legacy", "Legacy network observations (groups)"),
            ):
                records = network_rows(path, protocol)
                if protocol == "legacy":
                    first = next(records, None)
                    if first is None:
                        continue
                    records = chain((first,), records)
                lines.extend(section(label, columns, records, detailed))
        elif filename == "dns_extract_json.txt":
            lines.extend(section(title, columns, network_rows(path), detailed))
        else:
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
