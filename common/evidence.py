"""Verify Strato evidence and project enabled report fields without reopening SCAP."""

import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

PROCESS = ("proc.name", "proc.exepath", "user.name")
NETWORK = ("fd.sip", "fd.sport", "fd.l4proto", "proc.pid", *PROCESS, "timestamp_ns")
FIELDS = {
    "process": (*PROCESS, "proc.aname.1", "proc.aexepath.1"),
    "file": ("fd.name", *PROCESS, "proc.aexepath.1"),
    "connection": (*NETWORK, "evt.type", "evt.rawres", "result", "dns.domain"),
    "container": (
        "container.id",
        "container.name",
        "container.image.repository",
        "container.image.tag",
        "container.image.digest",
    ),
    "dns": (*NETWORK, "domain", "answer", "ttl"),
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


def network_address(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return None if address.is_unspecified or address.is_multicast else str(address)


def network_integer(value, minimum, maximum):
    # libsinsp may serialize numeric fields as either strings or integers.
    if type(value) is int or (isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,20}", value)):
        number = int(value)
        if minimum <= number <= maximum:
            return number
    return None


def network_domain(value):
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,253}", value):
        return value.lower()
    return None


def project_network(kind, row):
    row["fd.sip"] = network_address(row["fd.sip"])
    row["fd.sport"] = network_integer(row["fd.sport"], 1, 65535)
    row["proc.pid"] = network_integer(row["proc.pid"], 1, 2**31 - 1)
    row["timestamp_ns"] = network_integer(row["timestamp_ns"], 1, 2**63 - 1)
    protocol = row["fd.l4proto"]
    row["fd.l4proto"] = protocol if protocol in ("tcp", "udp") else None
    if kind == "connection":
        if not row["fd.sip"] or not row["fd.sport"]:
            return None
        # Old schema-1 producers lack protocol and outcome. Never infer success.
        event = row["evt.type"]
        row["evt.type"] = event if event in ("connect", "sendto", "sendmsg", "sendmmsg") else None
        row["evt.rawres"] = network_integer(row["evt.rawres"], -(2**63), 2**63 - 1)
        result = row["result"]
        row["result"] = result if result in ("success", "pending", "failed") else "unknown"
        if not row["fd.l4proto"] or row["evt.rawres"] is None or not row["evt.type"]:
            row["result"] = "unknown"
        row["dns.domain"] = (
            network_domain(row["dns.domain"]) if os.getenv("EXTRACT_DNS") == "true" else None
        )
    else:
        row["domain"] = network_domain(row["domain"])
        if not row["domain"]:
            return None
        row["answer"] = network_address(row["answer"])
        row["ttl"] = network_integer(row["ttl"], 0, 2**32 - 1) if row["answer"] else None
    return row


def project(kind, source):
    row = {}
    for field in FIELDS[kind]:
        key = field.replace(".1", "[1]")
        value = source.get(key, source.get(field))
        if value is not None and type(value) not in (str, int):
            raise ValueError("Invalid metadata")
        row[field] = None if value in ("", "<NA>", "N/A") else value
    if kind in ("connection", "dns"):
        return project_network(kind, row)
    # The plugin can also return host cgroup names such as system.slice.
    if kind == "container" and (
        not isinstance(row["container.id"], str)
        or not re.fullmatch(r"[a-f0-9]{12}(?:[a-f0-9]{52})?", row["container.id"])
    ):
        return None
    if kind == "container":
        tag = row["container.image.tag"]
        digest = row["container.image.digest"]
        if not isinstance(tag, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", tag):
            row["container.image.tag"] = None
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            row["container.image.digest"] = None
    return row if any(row.values()) else None


def docker_metadata(args, template):
    # Project at the CLI boundary. Read only the single informational GBS tag label.
    try:
        result = subprocess.run(
            ["docker", *args, "--format", template],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
    # A batch inspect can return useful results even when one container has exited.
    for line in result.stdout.splitlines():
        try:
            values = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if (
            isinstance(values, list)
            and len(values) == 4
            and all(isinstance(v, str) for v in values[:3])
            and (values[3] is None or isinstance(values[3], str))
        ):
            yield (*values[:3], values[3] or "")


def image_parts(reference, configured_tag=""):
    # Never mistake a Docker image/config ID or registry port for a manifest digest or tag.
    image, _, digest = reference.partition("@")
    if not image or image.startswith("sha256:") or re.fullmatch(r"[a-f0-9]{64}", image):
        return "", "", ""
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        digest = ""
    tag = ""
    if ":" in image.rsplit("/", 1)[-1]:
        image, tag = image.rsplit(":", 1)
    elif digest and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", configured_tag):
        # GBS runs by digest; its own label preserves the configured informational tag.
        tag = configured_tag
    return image, tag, digest


def enrich_containers(directory, containers):
    if os.getenv("REPORT_DETAILS", "true") != "true":
        return
    # Bound the command line and total lookup time even for busy shared hosts.
    ids = [cid for cid, row in containers.items() if len(row) < len(FIELDS["container"])][:256]
    if not ids:
        return

    records: dict[str, tuple[str, str, str]] = {}
    started, ready = directory / "started", directory / "ready"
    if started.is_file() and ready.is_file():
        args = [
            "events",
            "--since",
            str(int(started.stat().st_mtime)),
            "--until",
            f"{ready.stat().st_mtime:.9f}",
            "--filter",
            "type=container",
            "--filter",
            "event=start",
        ]
        for cid in ids:
            args.extend(["--filter", f"container={cid}"])
        template = (
            "[{{json .Actor.ID}},{{json .Actor.Attributes.name}},{{json .Actor.Attributes.image}},"
            '{{json (index .Actor.Attributes "ghost-based-sensors.image-tag")}}]'
        )
        for full_id, name, image, configured_tag in docker_metadata(args, template):
            records[full_id] = (name, image, configured_tag)

    # Prefer inspect for surviving containers, including those started before capture.
    template = (
        "[{{json .Id}},{{json .Name}},{{json .Config.Image}},"
        '{{json (index .Config.Labels "ghost-based-sensors.image-tag")}}]'
    )
    for full_id, name, image, configured_tag in docker_metadata(
        ["container", "inspect", *ids], template
    ):
        records[full_id] = (name.lstrip("/"), image, configured_tag)

    for cid in ids:
        matches = [
            data
            for key, data in records.items()
            if key.startswith(cid) and re.fullmatch(r"[a-f0-9]{64}", key)
        ]
        if len(matches) != 1:
            continue
        name, image, configured_tag = matches[0]
        repository, tag, digest = image_parts(image, configured_tag)
        row = containers[cid]
        if name:
            row.setdefault("container.name", name)
        if repository:
            row.setdefault("container.image.repository", repository)
        if row.get("container.image.repository") == repository:
            if tag:
                row.setdefault("container.image.tag", tag)
            if digest:
                row.setdefault("container.image.digest", digest)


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
        enrich_containers(directory, containers)
        for row in containers.values():
            db.execute("INSERT INTO evidence VALUES ('container', ?)", (json.dumps(row),))
        for kind in enabled:
            with (directory / FILES[kind][1]).open("x", encoding="utf-8") as output:
                if kind in ("connection", "dns"):
                    # Exact duplicate records are already removed. Group by the
                    # remaining metadata, retaining observation count and time range.
                    query = """
                        SELECT json_remove(data, '$.timestamp_ns'), count(*),
                               min(json_extract(data, '$.timestamp_ns')),
                               max(json_extract(data, '$.timestamp_ns'))
                        FROM evidence WHERE kind=?
                        GROUP BY 1 ORDER BY 1
                    """
                    for data, count, first, last in db.execute(query, (kind,)):
                        row = json.loads(data)
                        row.update(observations=count, first_seen_ns=first, last_seen_ns=last)
                        print(json.dumps(row), file=output)
                else:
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
