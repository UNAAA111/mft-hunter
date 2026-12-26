#!/usr/bin/env python3
"""Build a small synthetic $MFT with planted evidence, for the demo and the tests."""
import struct
import sys
from datetime import datetime, timezone

TICKS_TO_UNIX = 116444736000000000


def ticks(text, extra=0):
    when = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
    return int(when.timestamp()) * 10_000_000 + TICKS_TO_UNIX + extra


def resident(kind, data, name=""):
    encoded = name.encode("utf-16-le")
    offset = (24 + len(encoded) + 7) & ~7
    length = (offset + len(data) + 7) & ~7
    head = struct.pack("<IIBBHHHIHBB", kind, length, 0, len(name), 24, 0, 0, len(data), offset, 0, 0)
    return (head + encoded).ljust(offset, b"\0") + data.ljust(length - offset, b"\0")


def nonresident(size, name=""):
    encoded = name.encode("utf-16-le")
    length = (64 + len(encoded) + 8 + 7) & ~7
    head = struct.pack("<IIBBHHHQQHHIQQQ", 0x80, length, 1, len(name), 64, 0, 0, 0, 0, 64 + len(encoded), 0, 0, size, size, size)
    return (head + encoded).ljust(length, b"\0")


def si(times):
    return resident(0x10, struct.pack("<4Q", *times) + bytes(40))


def fn(name, parent, parent_seq, times, size=0, namespace=1):
    return resident(0x30, struct.pack("<5Q", parent | parent_seq << 48, *times) + struct.pack("<QQII", size, size, 0, 0)
                    + bytes([len(name.encode("utf-16-le")) // 2, namespace]) + name.encode("utf-16-le"))


def record(number, attrs, seq=1, flags=1, base=0, size=1024):
    body = b"".join(attrs) + struct.pack("<II", 0xFFFFFFFF, 0)
    count = size // 512 + 1
    head = struct.pack("<4sHHQHHHHIIQHHI", b"FILE", 48, count, 0, seq, 1, 56, flags, 56 + len(body), size, base, 9, 0, number)
    raw = bytearray(head.ljust(56, b"\0") + body)
    if len(raw) > size - 2:
        raise ValueError("record too large")
    raw = raw.ljust(size, b"\0")
    raw[48:50] = b"\x07\x00"  # update sequence number
    for i in range(1, count):
        end = i * 512
        raw[48 + i * 2:50 + i * 2] = raw[end - 2:end]
        raw[end - 2:end] = b"\x07\x00"
    return bytes(raw)


def build():
    normal = [ticks("2026-03-02T09:15:00", 1234567)] * 4
    dropped = [ticks("2026-03-10T22:41:07", 7654321)] * 4
    faked = [ticks("2019-12-07T09:09:00")] * 4  # copied from a Windows file, whole seconds only
    zone = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=http://files.example.test/invoice.pdf.exe\r\n"

    slots = {
        5: record(5, [si(normal), fn(".", 5, 5, normal, namespace=3)], seq=5, flags=3),
        30: record(30, [si(normal), fn("Users", 5, 5, normal)], flags=3),
        31: record(31, [si(normal), fn("Public", 30, 1, normal)], flags=3),
        32: record(32, [si(normal), fn("Downloads", 31, 1, normal)], flags=3),
        # Clean file
        33: record(33, [si(normal), fn("NOTES~1.TXT", 31, 1, normal, namespace=2), fn("notes for monday.txt", 31, 1, normal),
                        resident(0x80, b"buy milk")]),
        # Timestomped
        34: record(34, [si(faked), fn("svch0st.exe", 31, 1, dropped), nonresident(73802)]),
        # Double extension + Mark of the Web
        35: record(35, [si(dropped), fn("invoice.pdf.exe", 32, 1, dropped), nonresident(51200), resident(0x80, zone, "Zone.Identifier")]),
        # Executable hidden in an alternate data stream
        36: record(36, [si(normal), fn("readme.txt", 31, 1, normal), resident(0x80, b"hello"), resident(0x80, b"MZ" + bytes(60), "payload")]),
        # Deleted: flags=0 and the sequence number was bumped
        37: record(37, [si(dropped), fn("cleaner.bat", 32, 1, dropped), resident(0x80, b"@echo off")], seq=2, flags=0),
        # Parent record was reused, so the path is gone
        38: record(38, [si(normal), fn("lost.docx", 31, 9, normal), nonresident(20480)]),
        # Base record whose data stream lives in extension record 40
        39: record(39, [si(normal), fn("big.vhdx", 31, 1, normal)], seq=4),
        40: record(40, [nonresident(9_000_000_000)], base=39 | 4 << 48),
    }
    torn = bytearray(slots[33])
    torn[510:512] = b"\xff\xff"
    slots[41] = bytes(torn)
    return b"".join(slots.get(i, bytes(1024)) for i in range(42))


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "sample.mft"
    with open(target, "wb") as f:
        f.write(build())
    print("wrote", target)
