import contextlib
import csv
import io
import os
import tempfile
import unittest

import make_sample as ms
import mft_hunter as mh


class MftHunterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.mft = os.path.join(cls.tmp.name, "sample.mft")
        with open(cls.mft, "wb") as f:
            f.write(ms.build())
        cls.records, cls.damaged = mh.load(cls.mft)
        cls.rules = {(f["rule"], f["record"]): f for f in mh.analyse(cls.records)}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_paths_use_long_name(self):
        self.assertEqual(self.records[33].path, "/Users/Public/notes for monday.txt")

    def test_deleted_file_keeps_path(self):
        self.assertFalse(self.records[37].in_use)
        self.assertEqual(self.records[37].path, "/Users/Public/Downloads/cleaner.bat")

    def test_reused_parent_becomes_orphan(self):
        self.assertEqual(self.records[38].path, "/$Orphan/lost.docx")

    def test_extension_record_is_merged(self):
        self.assertNotIn(40, self.records)
        self.assertEqual(self.records[39].size, 9_000_000_000)

    def test_short_name_is_kept_when_it_is_the_only_one(self):
        rec = mh.parse_record(ms.record(50, [ms.fn("NOTES~1.TXT", 5, 5, [1] * 4, namespace=2)]), 50)
        mh.slim_down(rec)
        self.assertEqual(rec.best_name.name, "NOTES~1.TXT")

    def test_torn_record_is_counted_not_parsed(self):
        self.assertEqual(self.damaged, 1)
        self.assertNotIn(41, self.records)

    def test_fixups_restore_sector_ends(self):
        raw = bytearray(ms.record(50, [ms.resident(0x80, bytes(range(1, 256)) * 3)]))
        self.assertEqual(raw[510:512], b"\x07\x00")
        rec = mh.parse_record(bytes(raw), 50)
        self.assertEqual(rec.streams[""][1], bytes(range(1, 256)) * 3)

    def test_unused_data_is_not_kept_in_memory(self):
        self.assertEqual([n.name for n in self.records[33].names], ["notes for monday.txt"])
        self.assertEqual(self.records[33].streams[""], (8, b"bu"))
        self.assertEqual(self.records[36].streams["payload"], (62, b"MZ"))
        self.assertIn(b"HostUrl", self.records[35].streams["Zone.Identifier"][1])

    def test_expected_findings_and_nothing_else(self):
        self.assertEqual(set(self.rules), {
            ("timestomp", 34), ("double-extension", 35), ("downloaded-executable", 35),
            ("executable-in-ads", 36), ("deleted-executable", 37)})
        self.assertEqual(self.rules[("timestomp", 34)]["severity"], "high")
        self.assertIn("files.example.test", self.rules[("downloaded-executable", 35)]["detail"])

    def test_filetime(self):
        self.assertEqual(mh.iso(ms.ticks("2026-03-10T22:41:07", 7654321)), "2026-03-10T22:41:07.765432Z")
        self.assertEqual(mh.iso(0), "")
        self.assertEqual(mh.iso(2**64 - 1), "")

    def test_folder_loop_does_not_hang(self):
        t = [ms.ticks("2026-01-01T00:00:00")] * 4
        records = {n: mh.parse_record(ms.record(n, [ms.fn(name, parent, 1, t)], flags=3), n)
                   for n, name, parent in ((50, "a", 51), (51, "b", 50))}
        mh.resolve_paths(records)
        self.assertTrue(records[50].path.startswith("/$Orphan"))

    def test_outputs(self):
        out = {k: os.path.join(self.tmp.name, k) for k in ("csv", "body", "json")}
        with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())):
            mh.main([self.mft, "--csv", out["csv"], "--bodyfile", out["body"], "--json", out["json"]])
        with open(out["csv"], encoding="utf-8-sig", newline="") as f:
            self.assertEqual(len(list(csv.DictReader(f))), len(self.records))
        with open(out["body"], encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertTrue(all(line.count("|") == 10 for line in lines))
        stomped = next(line for line in lines if "svch0st.exe|" in line)
        self.assertTrue(stomped.endswith("|1575709740"))

    def test_garbage_input_exits_cleanly(self):
        path = os.path.join(self.tmp.name, "junk")
        with open(path, "wb") as f:
            f.write(b"not an mft" * 500)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.TextIOWrapper(io.BytesIO())):
            mh.main([path])


if __name__ == "__main__":
    unittest.main()
