"""Direct unit tests for the bounded, non-symlink scoped file reader.

These pin down the refusal cases of ``inputs.read_scoped`` so input
refactoring cannot silently widen what a scoped read will accept.
"""

import os
import tempfile
import unittest
from pathlib import Path

from open_security_agent.inputs import read_scoped


class ReadScopedTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.root = base / "root"
        (self.root / "nested").mkdir(parents=True)
        (self.root / "nested" / "file.txt").write_bytes(b"hello")
        # Files outside the scoped root that a read must never reach.
        self.outside_file = base / "secret.txt"
        self.outside_file.write_bytes(b"secret")
        self.outside_dir = base / "outside"
        self.outside_dir.mkdir()
        (self.outside_dir / "secret.txt").write_bytes(b"secret")

    def test_reads_nested_regular_file(self):
        result = read_scoped(self.root, "nested/file.txt", limit=5)
        self.assertEqual(result, b"hello")

    def test_refuses_path_traversal(self):
        refused = (
            "../secret.txt",
            "a/../b",
            "nested/../../secret.txt",
            "nested/../nested/file.txt",
            "..",
        )
        for relative in refused:
            with self.subTest(relative=relative):
                with self.assertRaises(ValueError):
                    read_scoped(self.root, relative, limit=100)

    def test_refuses_absolute_and_backslash_paths(self):
        refused = (
            "/etc/passwd",
            str(self.outside_file),
            "//server/share/secret.txt",
            r"nested\file.txt",
            r"..\secret.txt",
        )
        for relative in refused:
            with self.subTest(relative=relative):
                with self.assertRaises(ValueError):
                    read_scoped(self.root, relative, limit=100)

    @unittest.skipUnless(os.name == "nt", "Windows device names")
    def test_refuses_windows_device_and_drive_paths(self):
        # On POSIX these are ordinary relative names, so only the
        # Windows reader is expected to refuse them by name.
        refused = (
            "CON",
            "con.txt",
            "NUL",
            "COM1",
            "lpt9.txt",
            "nested/AUX",
            "C:/secret.txt",
        )
        for relative in refused:
            with self.subTest(relative=relative):
                with self.assertRaises(ValueError):
                    read_scoped(self.root, relative, limit=100)

    def test_refuses_file_exceeding_limit_but_allows_exact_limit(self):
        self.assertEqual(
            read_scoped(self.root, "nested/file.txt", limit=5), b"hello"
        )
        with self.assertRaisesRegex(ValueError, "at most 4 bytes"):
            read_scoped(self.root, "nested/file.txt", limit=4)

    def test_refuses_symlinked_file(self):
        link = self.root / "linked.txt"
        try:
            link.symlink_to(self.outside_file)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this platform")
        # POSIX reports ELOOP from O_NOFOLLOW; Windows raises ValueError.
        with self.assertRaises((OSError, ValueError)):
            read_scoped(self.root, "linked.txt", limit=100)

    def test_refuses_symlinked_directory_component(self):
        link = self.root / "linked-dir"
        try:
            link.symlink_to(self.outside_dir, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this platform")
        with self.assertRaises((OSError, ValueError)):
            read_scoped(self.root, "linked-dir/secret.txt", limit=100)

    def test_refuses_missing_and_directory_paths(self):
        with self.assertRaises((OSError, ValueError)):
            read_scoped(self.root, "nested/missing.txt", limit=100)
        with self.assertRaises((OSError, ValueError)):
            read_scoped(self.root, "nested", limit=100)


if __name__ == "__main__":
    unittest.main()
