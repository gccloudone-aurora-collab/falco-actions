"""Extract DNS question names from Strato's hex-encoded evt.buffer fields."""

import json
import struct
import sys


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


if __name__ == "__main__":
    domains = set()
    for line in sys.stdin:
        value = json.loads(line).get("evt.buffer", "")
        try:
            domains.update(question_names(bytes.fromhex(value.replace(":", ""))))
        except (ValueError, UnicodeDecodeError):
            # Snaplen can truncate DNS messages. Do not invent a partial name.
            continue
    for domain in sorted(domains):
        print(json.dumps({"domain": domain}))
