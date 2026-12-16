"""Generate a deterministic local DNS answer and TCP connection; verify GBS projection."""

import json
import os
import socket
import sys
from pathlib import Path


def generate():
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client,
        socket.socket() as listener,
        socket.socket() as stream,
    ):
        for sock in (resolver, client, listener, stream):
            sock.settimeout(5)
        resolver.bind(("127.0.0.77", 53))
        client.connect(resolver.getsockname())
        question = b"\x03gbs\x04test\x00\x00\x01\x00\x01"
        client.send(bytes.fromhex("123401000001000000000000") + question)
        _, peer = resolver.recvfrom(512)
        reply = (
            bytes.fromhex("123481800001000100000000")
            + question
            + bytes.fromhex("c00c000100010000003c00047f000001")
        )
        resolver.sendto(reply, peer)
        assert client.recvfrom(512)[0] == reply
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        stream.setblocking(True)
        stream.connect(listener.getsockname())
        listener.accept()[0].close()
        print(json.dumps([os.getpid(), listener.getsockname()[1]]))


def records(path):
    with path.open() as source:
        return [json.loads(line) for line in source]


def verify(directory, fixture):
    pid, port = json.loads(fixture.read_text())
    dns = records(directory / "dns_extract_json.txt")
    network = records(directory / "outbound.txt")
    answers = [
        row
        for row in dns
        if row["domain"] == "gbs.test"
        and row["answer"] == "127.0.0.1"
        and row["ttl"] == 60
        and row["proc.pid"] == pid
        and row["fd.sport"] == 53
        and row["fd.l4proto"] == "udp"
    ]
    assert answers
    matches = [
        row
        for row in network
        if row["fd.sip"] == "127.0.0.1"
        and row["fd.sport"] == port
        and row["proc.pid"] == pid
        and row["dns.domain"] == "gbs.test"
        and row["fd.l4proto"] == "tcp"
        and row["result"] == "success"
        and row["evt.rawres"] == 0
        and row["evt.type"] == "connect"
    ]
    assert matches
    assert matches[0]["first_seen_ns"] > answers[0]["first_seen_ns"]
    assert all(row["fd.sport"] > 0 for row in network)
    summary = (directory / "summary").read_text()
    assert "Outbound TCP connection observations (groups)" in summary
    assert "Outbound UDP observations (groups)" in summary
    assert "DNS response observations (groups)" in summary
    assert f"| \x60{port}\x60 | \x60gbs.test\x60 | \x60tcp\x60 | \x60success\x60 |" in summary


if __name__ == "__main__":
    if len(sys.argv) == 1:
        generate()
    else:
        verify(Path(sys.argv[2]), Path(sys.argv[3]))
