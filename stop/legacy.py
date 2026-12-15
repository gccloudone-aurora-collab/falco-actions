"""One compatibility pass for the pinned r6 image, which predates capture-time evidence."""

import json
import os
import struct
import subprocess
import sys
from pathlib import Path


def question_names(payload):
    if len(payload) < 12:
        return []
    questions = struct.unpack_from("!H", payload, 4)[0]
    offset = 12
    names = []
    for _ in range(questions):
        labels, seen, cursor, end = [], set(), offset, None
        while True:
            if cursor >= len(payload) or cursor in seen:
                raise ValueError("Truncated or cyclic DNS name")
            seen.add(cursor)
            size = payload[cursor]
            cursor += 1
            if size & 0xC0 == 0xC0:
                if cursor >= len(payload):
                    raise ValueError("Truncated DNS pointer")
                end = end or cursor + 1
                cursor = ((size & 0x3F) << 8) | payload[cursor]
                continue
            if size > 63 or cursor + size > len(payload):
                raise ValueError("Invalid DNS label")
            if size == 0:
                offset = (end or cursor) + 4  # QTYPE and QCLASS
                if offset > len(payload):
                    raise ValueError("Truncated question")
                break
            labels.append(payload[cursor : cursor + size].decode("ascii"))
            cursor += size
        if labels:
            names.append(".".join(labels))
    return names


# Strato evaluates each -e display expression for the current event. A single
# event may contribute to both the container inventory and another section.
FILTERS = {
    "process": 'evt.type in {"execve", "execveat"} and evt.rawres == 0',
    "file": 'evt.type in {"open", "openat", "openat2", "creat"} and evt.is_open_write == 1 and fd.typechar == "f" and fd.num >= 0',
    "connection": 'evt.type in {"connect", "sendto", "sendmsg", "sendmmsg"} and (fd.sip.v4 or fd.sip.v6)',
    "container": 'container.id and container.id != "host"',
    "dns": 'evt.type in {"recvmsg", "read", "recv", "recvfrom"} and fd.rport == 53 and fd.l4proto == "udp"',
}
PROCESS = ("proc.name", "proc.exepath", "user.name")
FIELDS = {
    "process": (*PROCESS, "proc.aname.1", "proc.aexepath.1"),
    "file": ("fd.name", *PROCESS, "proc.aexepath.1"),
    "connection": ("fd.sport", *PROCESS),
    "container": (
        "container.id",
        "container.name",
        "container.image.repository",
        "container.image.tag",
    ),
}


def convert(layers):
    # EK replaces periods in field names with underscores.
    def first(field):
        value = layers.get(field.replace(".", "_"))
        return value[0] if value else None

    for kind, query in FILTERS.items():
        if not first(query):
            continue
        if kind == "dns":
            try:
                data = bytes.fromhex((first("evt.buffer") or "").replace(":", ""))
                for domain in question_names(data):
                    yield {"dns": {"domain": domain}}
            except ValueError:
                continue
        else:
            row = {k: first(k) for k in FIELDS[kind] if first(k)}
            if kind == "connection":
                row["fd.sip"] = first("fd.sip.v4") or first("fd.sip.v6")
            yield {kind: row}


def extract(directory, image):
    command = [
        "docker",
        "run",
        "--rm",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--network",
        "none",
        "--log-driver",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "-v",
        f"{directory}/capture.scap:/tmp/capture.scap:ro",
        "--entrypoint",
        "strato",
        image,
        "-n",
        "-r",
        "/tmp/capture.scap",
        "-T",
        "ek",
        "-Y",
        " or ".join(f"({query})" for query in FILTERS.values()),
    ]
    fields = dict.fromkeys(key for keys in FIELDS.values() for key in keys)
    for field in (*fields, "fd.sip.v4", "fd.sip.v6", "evt.buffer", *FILTERS.values()):
        command.extend(["-e", field])
    count = 0
    with (directory / "evidence.jsonl").open("w", encoding="utf-8") as output:
        print('{"schema":1}', file=output)
        with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
            assert process.stdout is not None
            seen: set[str] = set()
            for line in process.stdout:
                item = json.loads(line)
                if "index" in item:
                    continue
                for row in convert(item["layers"]):
                    encoded = json.dumps(row)
                    if encoded in seen:
                        continue
                    if len(seen) >= 16384:
                        seen.clear()
                    seen.add(encoded)
                    print(encoded, file=output)
                    count += 1
            if process.wait():
                raise RuntimeError("Strato extraction failed")
        print(json.dumps({"complete": count}), file=output)


if __name__ == "__main__":
    extract(Path(os.environ["RECORDING"]), sys.argv[1])
