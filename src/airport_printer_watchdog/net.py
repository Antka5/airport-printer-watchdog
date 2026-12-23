"""Network checks: TCP port, Bonjour, CUPS queue."""

from __future__ import annotations

import random
import socket
import struct
import urllib.request
from urllib.parse import urlsplit


def probe(host: str, port: int, timeout: float = 5) -> str:
    """Return 'open', 'timeout', 'refused' or 'error'. A frozen print server times out."""
    try:
        with socket.create_connection((host, port), timeout):
            return "open"
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "error"


def advertises_printer(host: str) -> bool | None:
    """Ask the AirPort over mDNS if it sees a USB printer. None means no answer."""
    labels = b"".join(bytes([len(p)]) + p for p in b"_pdl-datastream._tcp.local".split(b"."))
    header = struct.pack(">6H", random.randrange(65536), 0, 1, 0, 0, 0)
    query = header + labels + b"\0" + struct.pack(">2H", 12, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        try:
            sock.sendto(query, (host, 5353))
            return struct.unpack(">H", sock.recv(9000)[6:8])[0] > 0
        except OSError:
            return None


def pending_jobs(cups_url: str, queue: str) -> int | None:
    """Count the unfinished jobs in a CUPS queue. None means CUPS did not answer."""

    def attr(tag: int, name: bytes, value: bytes) -> bytes:
        return struct.pack(">BH", tag, len(name)) + name + struct.pack(">H", len(value)) + value

    path = f"/printers/{queue}"
    body = struct.pack(">BBHIB", 2, 0, 0x000A, 1, 1)  # IPP 2.0, Get-Jobs
    body += attr(0x47, b"attributes-charset", b"utf-8")
    body += attr(0x48, b"attributes-natural-language", b"en")
    body += attr(0x45, b"printer-uri", f"ipp://{urlsplit(cups_url).netloc}{path}".encode())
    body += attr(0x44, b"which-jobs", b"not-completed")
    body += attr(0x44, b"requested-attributes", b"job-id") + b"\x03"
    headers = {"Content-Type": "application/ipp"}
    request = urllib.request.Request(cups_url.rstrip("/") + path, body, headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:
            data = reply.read()
    except OSError:
        return None
    if len(data) < 8 or struct.unpack(">H", data[2:4])[0] >= 0x0400:
        return None
    jobs, i = 0, 8
    while i < len(data) and data[i] != 0x03:
        tag, i = data[i], i + 1
        if tag < 0x10:  # start of a group, 0x02 is a job
            jobs += tag == 0x02
            continue
        for _ in range(2):  # skip the attribute name, then its value
            i += 2 + struct.unpack(">H", data[i : i + 2])[0]
    return jobs
