#!/usr/bin/env python3
"""Host regression tests for deterministic and safe ZIP packaging."""

import importlib.util
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("rez_package", ROOT / "scripts/package.py")
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class PackageTests(unittest.TestCase):
    def _fixture(self, root):
        for name in PACKAGE.REQUIRED:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("payload:" + name).encode())
            if name in PACKAGE.EXECUTABLES:
                path.chmod(0o755)
        return root

    def test_archive_is_byte_reproducible(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = self._fixture(base / "module")
            first, second = base / "one.zip", base / "two.zip"
            PACKAGE.create_archive(source, first)
            PACKAGE.create_archive(source, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            PACKAGE.verify_archive(first)

    def test_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = self._fixture(base / "module")
            (source / "link").symlink_to(source / "module.prop")
            with self.assertRaises(ValueError):
                PACKAGE.create_archive(source, base / "bad.zip")

    def test_rejects_missing_required_file(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = self._fixture(base / "module")
            (source / "module.prop").unlink()
            with self.assertRaises(ValueError):
                PACKAGE.create_archive(source, base / "bad.zip")

    def test_rejects_traversal_entry(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "bad.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("../escape", b"bad")
            with self.assertRaises(ValueError):
                PACKAGE.verify_archive(archive)

    def test_rejects_symlink_entry_in_existing_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = self._fixture(base / "module")
            archive = base / "symlink.zip"
            PACKAGE.create_archive(source, archive)
            with zipfile.ZipFile(archive, "a") as zf:
                info = zipfile.ZipInfo("payload-link")
                info.create_system = 3
                info.external_attr = (0o120777 << 16)
                zf.writestr(info, b"module.prop")
            with self.assertRaises(ValueError):
                PACKAGE.verify_archive(archive)


if __name__ == "__main__":
    unittest.main()
