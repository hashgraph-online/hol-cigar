"""Independent copied-source admission controls for protocol fault registration."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage_io_fault_protocol as protocol  # noqa: E402


class SourceAdmissionTests(unittest.TestCase):
    def test_source_links_are_refused_before_reading_the_target(self) -> None:
        repo = Path(__file__).resolve().parents[2]
        for name in protocol.PRODUCTION:
            with self.subTest(source=name), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory)
                source = fixture / "crates/cigar-context/src"
                for entry in protocol.PRODUCTION:
                    destination = source / entry
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes((repo / "crates/cigar-context/src" / entry).read_bytes())
                link = source / name
                target = fixture / "owned-synthetic-link-target.rs"
                link.rename(target)
                link.symlink_to(target)
                original_read = Path.read_bytes
                reads: list[Path] = []

                def observed_read(path: Path) -> bytes:
                    if path == link:
                        reads.append(path)
                        raise AssertionError("source link was read before admission")
                    return original_read(path)

                with mock.patch.object(Path, "read_bytes", observed_read):
                    with self.assertRaisesRegex(ValueError, "SourceSymlink"):
                        protocol.transforms(fixture, "control")
                self.assertEqual(reads, [])


if __name__ == "__main__":
    unittest.main()
