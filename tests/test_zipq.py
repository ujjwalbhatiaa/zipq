import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import zipq


def make_zip(entries, compression=zipfile.ZIP_DEFLATED):
    fd, path = tempfile.mkstemp(suffix=".zip")
    os.close(fd)
    with zipfile.ZipFile(path, "w", compression) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return path


class UnsafeReasonTests(unittest.TestCase):
    def test_plain_path_is_safe(self):
        self.assertIsNone(zipq.unsafe_reason("docs/readme.txt"))

    def test_dot_segments_are_safe(self):
        self.assertIsNone(zipq.unsafe_reason("./a/./b.txt"))

    def test_traversal_is_unsafe(self):
        self.assertIn("traversal", zipq.unsafe_reason("../evil.txt"))
        self.assertIn("traversal", zipq.unsafe_reason("a/../../evil.txt"))

    def test_absolute_is_unsafe(self):
        self.assertIn("absolute", zipq.unsafe_reason("/etc/passwd"))

    def test_windows_drive_is_unsafe(self):
        self.assertIn("drive", zipq.unsafe_reason("C:/evil.txt"))

    def test_backslash_traversal_is_unsafe(self):
        self.assertIn("traversal", zipq.unsafe_reason("..\\evil.txt"))

    def test_empty_name_is_unsafe(self):
        self.assertIsNotNone(zipq.unsafe_reason(""))


class InspectTests(unittest.TestCase):
    def setUp(self):
        self.paths = []

    def tearDown(self):
        for path in self.paths:
            os.unlink(path)

    def archive(self, entries, **kw):
        path = make_zip(entries, **kw)
        self.paths.append(path)
        return path

    def test_counts_and_sizes(self):
        path = self.archive([("a.txt", "hello"), ("dir/b.md", "# hi")])
        summary = zipq.inspect_archive(path)
        self.assertEqual(summary["entries"], 2)
        self.assertEqual(summary["files"], 2)
        self.assertEqual(summary["total_file_size"], 9)
        self.assertEqual(summary["extensions"], {".txt": 1, ".md": 1})
        self.assertEqual(summary["largest"]["name"], "a.txt")
        self.assertEqual(zipq.problems(summary), [])

    def test_directory_entries(self):
        path = self.archive([("dir/", ""), ("dir/a.txt", "x")])
        summary = zipq.inspect_archive(path)
        self.assertEqual(summary["directories"], 1)
        self.assertEqual(summary["files"], 1)

    def test_unsafe_entries_reported(self):
        path = self.archive([("../evil.txt", "x"), ("ok.txt", "y")])
        summary = zipq.inspect_archive(path)
        self.assertEqual([e["name"] for e in summary["unsafe"]],
                         ["../evil.txt"])
        self.assertTrue(zipq.problems(summary))

    def test_duplicates_reported(self):
        path = self.archive([("a.txt", "1"), ("a.txt", "2")])
        summary = zipq.inspect_archive(path)
        self.assertEqual(summary["duplicates"], ["a.txt"])

    def test_symlink_detected(self):
        path = self.archive([])
        with zipfile.ZipFile(path, "a") as zf:
            info = zipfile.ZipInfo("link")
            info.create_system = 3  # Unix
            info.external_attr = 0o120777 << 16
            zf.writestr(info, "target.txt")
        summary = zipq.inspect_archive(path)
        self.assertEqual(summary["symlinks"], ["link"])

    def test_verify_good_archive(self):
        path = self.archive([("a.txt", "hello world" * 50)])
        summary = zipq.inspect_archive(path, verify=True)
        self.assertTrue(summary["verified"])
        self.assertIsNone(summary["bad_crc_entry"])

    def test_stored_compression_named(self):
        path = self.archive([("a.txt", "hi")],
                            compression=zipfile.ZIP_STORED)
        summary = zipq.inspect_archive(path)
        self.assertEqual(summary["items"][0]["compression"], "stored")
        self.assertEqual(summary["items"][0]["compression_saved_percent"], 0.0)

    def test_crc32_is_hex(self):
        path = self.archive([("a.txt", "hello")])
        item = zipq.inspect_archive(path)["items"][0]
        self.assertEqual(len(item["crc32"]), 8)
        int(item["crc32"], 16)  # must parse as hex


class CliTests(unittest.TestCase):
    def setUp(self):
        self.path = make_zip([("a.txt", "hello")])

    def tearDown(self):
        os.unlink(self.path)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = zipq.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_plain_run(self):
        code, out, _ = self.run_cli([self.path])
        self.assertEqual(code, 0)
        self.assertIn("1 entries", out)
        self.assertIn("no problems", out)

    def test_list_flag(self):
        code, out, _ = self.run_cli(["-l", self.path])
        self.assertEqual(code, 0)
        self.assertIn("a.txt", out)

    def test_json_output(self):
        code, out, _ = self.run_cli(["--json", self.path])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["entries"], 1)

    def test_check_passes_clean_archive(self):
        code, _, _ = self.run_cli(["--check", self.path])
        self.assertEqual(code, 0)

    def test_check_fails_unsafe_archive(self):
        bad = make_zip([("../evil.txt", "x")])
        try:
            code, out, _ = self.run_cli(["--check", bad])
            self.assertEqual(code, 1)
            self.assertIn("unsafe", out)
        finally:
            os.unlink(bad)

    def test_missing_file_exit_2(self):
        code, _, err = self.run_cli(["/nonexistent/nope.zip"])
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)

    def test_not_a_zip_exit_2(self):
        fd, path = tempfile.mkstemp(suffix=".zip")
        os.write(fd, b"this is not a zip")
        os.close(fd)
        try:
            code, _, err = self.run_cli([path])
            self.assertEqual(code, 2)
            self.assertIn("not a ZIP", err)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
