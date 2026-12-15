"""Verify Strato evidence and project enabled report fields without reopening SCAP."""

import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

PROCESS = ("proc.name", "proc.exepath", "user.name")
FIELDS = {
    "process": (*PROCESS, "proc.aname.1", "proc.aexepath.1"),
    "file": ("fd.name", *PROCESS, "proc.aexepath.1"),
    "connection": ("fd.sip", "fd.sport", *PROCESS),
    "container": (
        "container.id",
        "container.name",
        "container.image.repository",
        "container.image.tag",
    ),
    "dns": ("domain",),
}
FILES = {
    "process": ("EXTRACT_PROCESSES", "proc.txt"),
    "file": ("EXTRACT_WRITTEN_FILES", "files_written.txt"),
    "connection": ("EXTRACT_CONNECTIONS", "outbound.txt"),
    "container": ("EXTRACT_CONTAINERS", "containers.txt"),
    "dns": ("EXTRACT_DNS", "dns_extract_json.txt"),
}
FILTERS = {"processes": "process", "written_files": "file", "outbound_connections": "connection"}


def observations(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing evidence")
    with path.open(encoding="utf-8") as stream:
        if json.loads(next(stream)) != {"schema": 1}:
            raise ValueError("Unsupported schema")
        for index, line in enumerate(stream):
            record = json.loads(line)
            if record == {"complete": index} and type(record["complete"]) is int:
                if stream.readline():
                    raise ValueError("Unexpected trailing evidence")
                return
            if not isinstance(record, dict) or len(record) != 1:
                raise ValueError("Malformed record")
            kind, row = next(iter(record.items()))
            if kind not in FIELDS or not isinstance(row, dict):
                raise ValueError("Invalid observation")
            yield kind, row
    raise ValueError("Incomplete evidence")


def predicate(kind, expression):
    # Only the documented metadata subset is available after capture. Reject
    # unsupported filters instead of silently including an excluded row.
    match = re.fullmatch(r"([\w.]+) (matches|in|==) (.+)", expression.strip())
    if not match or match[1] not in FIELDS[kind]:
        raise ValueError("Unsupported filter field or operator")
    field, op, value = match.groups()
    if op == "in" and value.startswith("{") and value.endswith("}"):
        choices = set(json.loads("[" + value[1:-1] + "]"))
        return lambda row: row[field] in choices
    if op == "==":
        expected = json.loads(value)
        return lambda row: row[field] == expected
    if op == "matches":
        pattern = re.compile(json.loads(value))
        return lambda row: pattern.search(str(row[field] or ""))
    raise ValueError("Unsupported filter")


def split_condition(condition):
    """Split on conjunctions outside JSON strings, preserving escapes for predicate()."""
    decoder = json.JSONDecoder()
    separator = " and "
    start = pos = 0
    while pos < len(condition):
        if condition[pos] == '"':
            _, pos = decoder.raw_decode(condition, pos)
        elif condition.startswith(separator, pos):
            yield condition[start:pos]
            pos += len(separator)
            start = pos
        else:
            pos += 1
    yield condition[start:]


def exclusions(config):
    result: dict[str, list] = {key: [] for key in FIELDS}
    for section, rules in json.loads(config.read_text()).items():
        kind = FILTERS[section]
        for rule in rules:
            tests = [predicate(kind, part) for part in split_condition(rule["condition"])]
            result[kind].append(tests)
    return result


def project(kind, source):
    row = {}
    for field in FIELDS[kind]:
        key = field.replace(".1", "[1]")
        value = source.get(key, source.get(field))
        if value is not None and type(value) not in (str, int):
            raise ValueError("Invalid metadata")
        row[field] = None if value in ("", "<NA>", "N/A") else value
    if kind == "connection":
        if not row["fd.sip"]:
            return None
        address = ipaddress.ip_address(row["fd.sip"])
        if not address.is_global or address.is_multicast:
            return None
        row["fd.sip"] = str(address)
    if kind == "container":
        identifier = row["container.id"]
        if not isinstance(identifier, str) or identifier == "host" or identifier.endswith(".slice"):
            return None
    if kind == "dns":
        domain = row["domain"]
        if not domain or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,253}", domain):
            return None
        row["domain"] = domain.lower()
    return row if any(row.values()) else None


def docker_rows(*args):
    """Request only ID, name and image. Docker history may be unavailable."""
    try:
        result = subprocess.run(
            ["docker", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) == 3 and re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            yield fields


def image_fields(image):
    # A registry port is not a tag. Digest-only references have no known tag.
    ref = image.partition("@")[0]
    if not ref or ref.startswith("sha256:") or re.fullmatch(r"[0-9a-f]{64}", ref):
        return {}
    if ":" in ref.rsplit("/", 1)[-1]:
        repository, tag = ref.rsplit(":", 1)
        return {"container.image.repository": repository, "container.image.tag": tag}
    return {"container.image.repository": ref}


def enrich_containers(containers):
    """Join Docker metadata only to IDs already observed by Strato."""
    missing = {
        key: row
        for key, row in containers.items()
        if re.fullmatch(r"[0-9a-f]{12}(?:[0-9a-f]{52})?", key)
        and len(row) < len(FIELDS["container"])
    }
    if not missing:
        return
    # Prefer current names. Removed (--rm) containers survive only in the
    # daemon's bounded event history. Always give events an end time.
    sources = (
        ("ps", "-a", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"),
        (
            "events",
            "--since",
            "0",
            "--until",
            f"{time.time():.6f}",
            "--filter",
            "type=container",
            "--filter",
            "event=start",
            "--format",
            "{{.Actor.ID}}\t{{.Actor.Attributes.name}}\t{{.Actor.Attributes.image}}",
        ),
    )
    for args in sources:
        for identifier, name, image in docker_rows(*args):
            row = missing.get(identifier) or missing.get(identifier[:12])
            if row is None:
                continue
            if name and name != "<no value>":
                row.setdefault("container.name", name)
            if image != "<no value>":
                for field, value in image_fields(image).items():
                    row.setdefault(field, value)
        if all(len(row) == len(FIELDS["container"]) for row in missing.values()):
            break


def prepare(directory, config):
    filters = exclusions(config)
    enabled = {k for k, (flag, _) in FILES.items() if os.getenv(flag) == "true"}
    if os.getenv("EXTRACT_HASHES") == "true":
        enabled.add("process")
    containers: dict[str, dict] = {}
    # Deduplicate on disk inside the private recording, including across the
    # bounded cache windows used by dumpcalls. No external sort scratch files.
    db = sqlite3.connect(directory / "metadata.db")
    try:
        db.execute("CREATE TABLE evidence (kind, data, PRIMARY KEY(kind, data)) WITHOUT ROWID")
        for kind, source in observations(directory / "evidence.jsonl"):
            if kind not in enabled:
                continue
            row = project(kind, source)
            if not row or any(all(test(row) for test in rule) for rule in filters[kind]):
                continue
            if kind == "container":
                current = containers.setdefault(row["container.id"], {})
                current.update({key: value for key, value in row.items() if value})
            else:
                db.execute("INSERT OR IGNORE INTO evidence VALUES (?, ?)", (kind, json.dumps(row)))
        if os.getenv("REPORT_DETAILS", "true") == "true":
            enrich_containers(containers)
        for row in containers.values():
            db.execute("INSERT INTO evidence VALUES ('container', ?)", (json.dumps(row),))
        for kind in enabled:
            with (directory / FILES[kind][1]).open("x", encoding="utf-8") as output:
                for (data,) in db.execute(
                    "SELECT data FROM evidence WHERE kind=? ORDER BY data", (kind,)
                ):
                    print(data, file=output)
    finally:
        db.close()
        (directory / "metadata.db").unlink(missing_ok=True)


if __name__ == "__main__":
    root = Path(os.environ["RECORDING"])
    if sys.argv[1] == "verify":
        for _ in observations(root / "evidence.jsonl"):
            pass
    elif sys.argv[1] == "prepare":
        prepare(root, Path(sys.argv[2]))
