"""Add reputation data to copies of GBS evidence, without uploading files."""

import argparse
import ipaddress
import json
import os
import re
import sys
import time
from contextlib import ExitStack
from http.client import HTTPException
from itertools import zip_longest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

SOURCES = {
    "ips": ("fd.sip", "ip_addresses"),
    "domains": ("domain", "domains"),
    "hashes": ("sha256", "files"),
}
LOCAL_SUFFIXES = {
    "arpa",
    "corp",
    "example",
    "home",
    "internal",
    "invalid",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "onion",
    "test",
}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def normalize(mode, value):
    if not isinstance(value, str) or not value.isascii():
        return None
    value = value.lower()
    if mode == "hashes":
        return value if re.fullmatch(r"[a-f0-9]{64}", value) else None
    if mode == "ips":
        if "%" in value:
            return None
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        if isinstance(address, ipaddress.IPv6Address):
            if address.is_site_local:
                return None
            address = address.ipv4_mapped or address
        if address.is_global and not address.is_multicast and not address.is_reserved:
            return str(address)
        return None

    name = value.removesuffix(".")
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or labels[-1] in LOCAL_SUFFIXES
        or labels[-1].isdigit()
        or not all(LABEL.fullmatch(s) for s in labels)
    ):
        return None
    return name


def result(verdict, score=None, malicious=None, suspicious=None):
    return {
        "reputation": verdict,
        "Community score": score,
        "Malicious engines": malicious,
        "Suspicious engines": suspicious,
    }


def classify(payload):
    attrs = payload["data"]["attributes"]
    score = attrs.get("reputation")
    if type(score) is not int:
        score = None
    stats = attrs.get("last_analysis_stats")
    if not isinstance(stats, dict):
        return result("Unknown", score)
    malicious, suspicious = stats.get("malicious"), stats.get("suspicious")
    if type(malicious) is not int or type(suspicious) is not int or min(malicious, suspicious) < 0:
        return result("Unknown", score)
    if max(malicious, suspicious) >= 3:
        verdict = "Suspicious"
    elif malicious or suspicious:
        verdict = "Review"
    elif any(type(stats.get(k)) is int and stats[k] > 0 for k in ("harmless", "undetected")):
        verdict = "No detections"
    else:
        verdict = "Unknown"
    return result(verdict, score, malicious, suspicious)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        # Never forward x-apikey to another URL.
        return None


class ReputationClient:
    def __init__(self, key):
        self.key = key
        self.opener = build_opener(NoRedirect())
        self.cache = {}
        self.deadline = time.monotonic() + 30
        self.stopped = False

    def stop(self, reason):
        self.stopped = True
        print(f"Reputation lookups stopped ({reason}). Remaining lookups skipped.", file=sys.stderr)

    def lookup(self, mode, value):
        target = normalize(mode, value)
        if not target:
            return result("Skipped")
        endpoint = SOURCES[mode][1]
        path = f"{endpoint}/{target}"
        if path in self.cache:
            return self.cache[path]
        if self.stopped:
            return result("Skipped")
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            self.stop("time budget reached")
            return result("Skipped")

        report = result("Unknown")
        try:
            request = Request(
                f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": self.key}
            )
            with self.opener.open(request, timeout=min(5, remaining)) as response:
                report = classify(json.load(response))
        except HTTPError as exc:
            exc.close()
            if exc.code != 404:
                self.stop(f"HTTP {exc.code}")
        except (OSError, HTTPException):
            self.stop("network error")
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
            # A malformed response must not discard this or subsequent evidence.
            pass
        self.cache[path] = report
        return report


def enrich(client, sources, directory):
    # Interleave sources so a long IP list does not consume the whole quota.
    with ExitStack() as stack:
        streams = []
        for mode, path in sources.items():
            reader = stack.enter_context(path.open(encoding="utf-8"))
            writer = stack.enter_context((directory / path.name).open("x", encoding="utf-8"))
            streams.append((mode, reader, writer))
        for lines in zip_longest(*(reader for _, reader, _ in streams)):
            for (mode, _, writer), line in zip(streams, lines, strict=True):
                if not line or not line.strip():
                    continue
                row = json.loads(line)
                row.update(client.lookup(mode, row.get(SOURCES[mode][0])))
                print(json.dumps(row), file=writer)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    for mode in SOURCES:
        parser.add_argument(f"--{mode}", type=Path)
    args = vars(parser.parse_args())
    key = os.environ.get("REPUTATION_API_KEY", "").strip()
    if key:
        sources = {mode: args[mode] for mode in SOURCES if args[mode] and args[mode].is_file()}
        enrich(ReputationClient(key), sources, args["output_dir"])


if __name__ == "__main__":
    main()
