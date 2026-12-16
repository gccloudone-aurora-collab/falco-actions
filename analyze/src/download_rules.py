"""Fetch a trusted rule file. The caller limits total runtime and cleans up."""

import hashlib
import os
import re
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 1024 * 1024


def download(url: str, digest: str) -> bytes:
    """Use a single unauthenticated request with no redirect handling."""
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or "#" in url
        or "\\" in url
        or re.search(r"[\x00-\x20\x7f]", url)
        or parts.port == 0
    ):
        raise ValueError("Expected a direct HTTPS URL")
    if digest and not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        raise ValueError("Invalid SHA-256")

    connection = HTTPSConnection(parts.hostname, parts.port, timeout=15)
    try:
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        connection.request("GET", target)
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError("Unexpected response")
            length = response.length
            data = response.read(MAX_BYTES + 1)
            if not data.strip() or len(data) > MAX_BYTES:
                raise ValueError("Invalid rule file size")
            if length is not None and len(data) != length:
                raise ValueError("Incomplete response")
    finally:
        connection.close()

    if digest and hashlib.sha256(data).hexdigest() != digest.lower():
        raise ValueError("SHA-256 mismatch")
    return data


if __name__ == "__main__":
    rules = download(os.environ["CUSTOM_RULE_FILE"], os.getenv("CUSTOM_RULE_SHA256", ""))
    with (Path(os.environ["RECORDING"]) / "custom_rules.yaml").open("xb") as output:
        output.write(rules)
