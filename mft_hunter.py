#!/usr/bin/env python3
"""mft-hunter: parse an NTFS $MFT, build a timeline and flag suspicious files."""
import argparse
import csv
import json
import re
import struct
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)
TICKS_TO_UNIX = 116444736000000000
ROOT = 5
MASK48 = (1 << 48) - 1

EXECUTABLE = {"exe", "dll", "sys", "scr", "com", "pif", "ps1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi", "lnk"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|zip)\s*\.(exe|scr|com|pif|bat|cmd|vbs|js|hta|lnk)$", re.I)
USER_WRITABLE = re.compile(r"/(temp|tmp|downloads|public|programdata|appdata|\$recycle\.bin|perflogs)/", re.I)
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


def to_datetime(ticks):
    """Windows FILETIME (100 ns ticks since 1601) to datetime, or None if unusable."""
    if not ticks:
        return None
    try:
        return EPOCH_1601 + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None


def iso(ticks):
    when = to_datetime(ticks)
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if when else ""


@dataclass(slots=True)
class FileName:
    parent: int
    parent_seq: int
    times: tuple  # created, modified, mft modified, accessed
    size: int
    namespace: int
    name: str


@dataclass(slots=True)
class Record:
    number: int
    sequence: int
    in_use: bool
    is_dir: bool
    base: int
    base_seq: int
    si: tuple = ()
    names: list = field(default_factory=list)
    streams: dict = field(default_factory=dict)  # name -> (size, resident bytes or None)
    path: str = ""

    @property
    def best_name(self):
        # Namespace 2 is the short 8.3 name, so use it only when nothing else exists.
        return min(self.names, key=lambda n: n.namespace == 2) if self.names else None

    @property
    def size(self):
        if "" in self.streams:
            return self.streams[""][0]
        return self.best_name.size if self.names else 0


def apply_fixups(raw):
    """Undo NTFS update-sequence protection. Raises ValueError on a torn record."""
    offset, count = struct.unpack_from("<HH", raw, 4)
    if count < 2 or offset + count * 2 > len(raw):
        raise ValueError("bad update sequence array")
    expected = raw[offset:offset + 2]
    for i in range(1, count):
        end = i * 512
        if end > len(raw):
            break
        if raw[end - 2:end] != expected:
            raise ValueError("update sequence mismatch")
        raw[end - 2:end] = raw[offset + i * 2:offset + i * 2 + 2]


def parse_file_name(data):
    if len(data) < 66:
        return None
    parent, *times = struct.unpack_from("<5Q", data, 0)
    size = struct.unpack_from("<Q", data, 48)[0]
    length, namespace = data[64], data[65]
    name = data[66:66 + length * 2].decode("utf-16-le", "replace")
    return FileName(parent & MASK48, parent >> 48, tuple(times), size, namespace, name)


def parse_record(raw, index):
    """Parse one FILE record. Returns None for an unused slot."""
    if raw[:4] != b"FILE":
        return None
    raw = bytearray(raw)
    apply_fixups(raw)
    sequence, _links, pos, flags, used = struct.unpack_from("<HHHHI", raw, 16)
    base = struct.unpack_from("<Q", raw, 32)[0]
    rec = Record(index, sequence, bool(flags & 1), bool(flags & 2), base & MASK48, base >> 48)
    end = min(used, len(raw))
    while pos + 24 <= end:
        kind, length = struct.unpack_from("<II", raw, pos)
        if kind == 0xFFFFFFFF or length < 24 or pos + length > end:
            break
        attr = bytes(raw[pos:pos + length])
        pos += length
        nonresident, name_len = attr[8], attr[9]
        name_off = struct.unpack_from("<H", attr, 10)[0]
        name = attr[name_off:name_off + name_len * 2].decode("utf-16-le", "replace")
        if nonresident:
            if kind == 0x80 and len(attr) >= 56:
                first_vcn = struct.unpack_from("<Q", attr, 16)[0]
                if first_vcn == 0:  # later extents of a split stream carry no size
                    rec.streams[name] = (struct.unpack_from("<Q", attr, 48)[0], None)
            continue
        size, offset = struct.unpack_from("<IH", attr, 16)
        data = attr[offset:offset + size]
        if kind == 0x10 and len(data) >= 32:
            rec.si = struct.unpack_from("<4Q", data, 0)
        elif kind == 0x30:
            parsed = parse_file_name(data)
            if parsed:
                rec.names.append(parsed)
        elif kind == 0x80:
            rec.streams[name] = (size, data)
    return rec


def slim_down(rec):
    """Keep only what is used later, because a big volume has millions of records."""
    rec.names = [n for n in rec.names if n.namespace != 2] or rec.names  # short 8.3 names
    for name, (size, data) in rec.streams.items():  # small files are stored inside the $MFT
        if data and name != "Zone.Identifier":
            rec.streams[name] = (size, data[:2])


def detect_record_size(head):
    size = struct.unpack_from("<I", head, 28)[0] if head[:4] == b"FILE" and len(head) >= 32 else 0
    return size if size in (1024, 4096) else 1024


def load(path):
    """Read a whole $MFT. Returns ({record number: Record}, number of damaged records)."""
    records, extensions, damaged = {}, [], 0
    with open(path, "rb") as f:
        size = detect_record_size(f.read(64))
        f.seek(0)
        index = 0
        while len(raw := f.read(size)) == size:
            try:
                rec = parse_record(raw, index)
            except (ValueError, struct.error, IndexError):
                rec, damaged = None, damaged + 1
            if rec:
                slim_down(rec)
            if rec and rec.base:
                extensions.append(rec)
            elif rec:
                records[index] = rec
            index += 1
    # A file with many attributes spills into extension records. Fold them back in.
    for ext in extensions:
        owner = records.get(ext.base)
        if owner and owner.sequence == ext.base_seq:
            owner.names.extend(ext.names)
            for name, stream in ext.streams.items():
                owner.streams.setdefault(name, stream)
    resolve_paths(records)
    return records, damaged


def resolve_paths(records):
    cache = {ROOT: ""}

    def parent_ok(ref, seq):
        parent = records.get(ref)
        if not parent or not parent.is_dir or not parent.names:
            return False
        # Windows bumps the sequence number when it frees a record.
        return parent.sequence == seq or (not parent.in_use and parent.sequence == seq + 1)

    def folder(ref, seq):
        chain, seen = [], set()
        while True:
            # Check the sequence before the cache: a reused folder is not the original parent.
            if ref != ROOT and (ref in seen or not parent_ok(ref, seq)):
                base = "/$Orphan"
                break
            if ref in cache:
                base = cache[ref]
                break
            seen.add(ref)
            chain.append(ref)
            up = records[ref].best_name
            ref, seq = up.parent, up.parent_seq
        for item in reversed(chain):
            base = f"{base}/{records[item].best_name.name}"
            # An orphan chain may resolve differently for another child, so do not cache it.
            if not base.startswith("/$Orphan"):
                cache[item] = base
        return base

    for number, rec in records.items():
        if number == ROOT:
            rec.path = "/"
        elif rec.names:
            name = rec.best_name
            rec.path = f"{folder(name.parent, name.parent_seq)}/{name.name}"


def analyse(records):
    """Return findings as dicts, most important first."""
    found = []

    def add(rec, severity, rule, detail):
        found.append({"severity": severity, "rule": rule, "record": rec.number, "path": rec.path,
                      "deleted": not rec.in_use, "detail": detail})

    for rec in records.values():
        if not rec.names or rec.number < 24:  # 0-23 are NTFS system files
            continue
        name = rec.best_name.name
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        fn_created = rec.best_name.times[0]

        if rec.si and rec.si[0] and fn_created and not rec.is_dir:
            backdated = fn_created - rec.si[0] > 10_000_000  # more than one second
            rounded = rec.si[0] % 10_000_000 == 0 and fn_created % 10_000_000 != 0
            if backdated and (rounded or ext in EXECUTABLE):
                add(rec, "high" if rounded else "medium", "timestomp",
                    f"$SI created {iso(rec.si[0])} is before $FN created {iso(fn_created)}"
                    + (" and has no sub-second part" if rounded else ""))

        for stream, (size, data) in rec.streams.items():
            if stream == "Zone.Identifier":
                text = (data or b"").decode("utf-8", "replace")
                url = re.search(r"^HostUrl=(\S+)", text, re.M)
                if "ZoneId=3" in text and ext in EXECUTABLE:
                    add(rec, "medium", "downloaded-executable", f"From the internet: {url[1] if url else 'source not recorded'}")
            elif stream and data and data[:2] == b"MZ":
                add(rec, "high", "executable-in-ads", f"Stream '{stream}' starts with an MZ header ({size} bytes)")
            elif stream and stream.rsplit(".", 1)[-1].lower() in EXECUTABLE:
                add(rec, "high", "executable-in-ads", f"Stream '{stream}' ({size} bytes)")

        if DOUBLE_EXT.search(name):
            add(rec, "high", "double-extension", name)
        if BIDI.search(name):
            add(rec, "high", "bidi-character", f"Name hides its real order: {ascii(name)}")
        if not rec.in_use and ext in EXECUTABLE and USER_WRITABLE.search(rec.path):
            add(rec, "medium", "deleted-executable", "Deleted from a user-writable folder")

    rank = {"high": 0, "medium": 1}
    return sorted(found, key=lambda f: (rank[f["severity"]], f["path"]))


FIELDS = ["record", "sequence", "in_use", "is_dir", "size", "path",
          "si_created", "si_modified", "si_mft_modified", "si_accessed",
          "fn_created", "fn_modified", "fn_mft_modified", "fn_accessed", "streams"]


def write_csv(records, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        out = csv.writer(f)
        out.writerow(FIELDS)
        for r in records.values():
            fn = r.best_name.times if r.names else (0,) * 4
            out.writerow([r.number, r.sequence, r.in_use, r.is_dir, r.size, r.path,
                          *map(iso, r.si or (0,) * 4), *map(iso, fn), ";".join(s for s in r.streams if s)])


def write_bodyfile(records, path):
    """Sleuth Kit 3.x body format, ready for mactime."""
    def unix(ticks):
        return max(0, (ticks - TICKS_TO_UNIX) // 10_000_000) if ticks else 0

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for r in records.values():
            if not r.path:
                continue
            name = r.path.replace("|", "%7C").replace("\n", "%0A")
            mode = "d/drwxrwxrwx" if r.is_dir else "r/rrwxrwxrwx"
            sets = [(r.si, "")] + ([(r.best_name.times, " ($FILE_NAME)")] if r.names else [])
            for times, tag in sets:
                if times:
                    created, modified, changed, accessed = map(unix, times)
                    gone = "" if r.in_use else " (deleted)"
                    f.write(f"0|{name}{tag}{gone}|{r.number}|{mode}|0|0|{r.size}|{accessed}|{modified}|{changed}|{created}\n")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mft", help="path to an extracted $MFT file")
    p.add_argument("--csv", metavar="FILE", help="write every record to CSV")
    p.add_argument("--bodyfile", metavar="FILE", help="write a mactime bodyfile")
    p.add_argument("--json", metavar="FILE", help="write findings to JSON")
    args = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")

    try:
        records, damaged = load(args.mft)
    except OSError as e:
        p.exit(2, f"error: {e}\n")
    if not records:
        p.exit(2, "error: no FILE records found. Is this really an $MFT?\n")

    findings = analyse(records)
    kinds = Counter(("directories" if r.is_dir else "files") if r.in_use else "deleted" for r in records.values())
    print(f"Records: {len(records)}  files: {kinds['files']}  directories: {kinds['directories']}  "
          f"deleted: {kinds['deleted']}  damaged: {damaged}\n")
    for f in findings:
        print(f"[{f['severity'].upper():6}] {f['rule']:22} {f['path']}{' (deleted)' if f['deleted'] else ''}\n"
              f"         {f['detail']}")
    print(f"\n{len(findings)} finding(s). Treat them as leads to verify, not as proof.")

    if args.csv:
        write_csv(records, args.csv)
    if args.bodyfile:
        write_bodyfile(records, args.bodyfile)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump(findings, out, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
