import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from evidence_manifest import (
    ManifestValidationError,
    main,
    validate_manifest,
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)

    @staticmethod
    def manifest(*entries: tuple[str, str]) -> dict[str, object]:
        return {
            "evidence": [
                {"path": path, "sha256": digest} for path, digest in entries
            ]
        }

    def test_valid_manifest_returns_deterministic_path_sorted_result(self) -> None:
        (self.root / "nested").mkdir()
        (self.root / "z.txt").write_bytes(b"last")
        (self.root / "nested" / "a.bin").write_bytes(b"first\x00bytes")

        result = validate_manifest(
            self.manifest(
                ("z.txt", sha256(b"last")),
                ("nested/a.bin", sha256(b"first\x00bytes")),
            ),
            self.root,
        )

        self.assertEqual([item.path for item in result], ["nested/a.bin", "z.txt"])
        self.assertEqual([item.size for item in result], [11, 4])

    def test_rejects_absolute_path(self) -> None:
        with self.assertRaisesRegex(ManifestValidationError, "must be relative"):
            validate_manifest(self.manifest(("/etc/passwd", "0" * 64)), self.root)

    def test_rejects_lexical_path_traversal(self) -> None:
        with self.assertRaisesRegex(ManifestValidationError, "path traversal"):
            validate_manifest(self.manifest(("../outside", "0" * 64)), self.root)

    def test_rejects_symlink_path_traversal(self) -> None:
        outside = self.root.parent / f"{self.root.name}-outside"
        outside.mkdir()
        self.addCleanup(outside.rmdir)
        (outside / "evidence.bin").write_bytes(b"outside")
        self.addCleanup((outside / "evidence.bin").unlink)
        try:
            os.symlink(outside, self.root / "escape", target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symbolic links unavailable: {exc}")

        with self.assertRaisesRegex(ManifestValidationError, "escapes evidence root"):
            validate_manifest(
                self.manifest(("escape/evidence.bin", sha256(b"outside"))), self.root
            )

    def test_rejects_duplicate_paths(self) -> None:
        (self.root / "file.bin").write_bytes(b"same")
        digest = sha256(b"same")
        with self.assertRaisesRegex(ManifestValidationError, "duplicate evidence path"):
            validate_manifest(
                self.manifest(("file.bin", digest), ("file.bin", digest)), self.root
            )

    def test_rejects_malformed_hashes(self) -> None:
        (self.root / "file.bin").write_bytes(b"content")
        malformed = ["a" * 63, "A" * 64, "g" * 64]
        for digest in malformed:
            with self.subTest(digest=digest):
                with self.assertRaisesRegex(
                    ManifestValidationError, "64 lowercase hexadecimal"
                ):
                    validate_manifest(self.manifest(("file.bin", digest)), self.root)

    def test_rejects_missing_files(self) -> None:
        with self.assertRaisesRegex(ManifestValidationError, "is missing"):
            validate_manifest(
                self.manifest(("missing.bin", sha256(b"missing"))), self.root
            )

    def test_rejects_non_files(self) -> None:
        (self.root / "directory").mkdir()
        with self.assertRaisesRegex(ManifestValidationError, "is not a file"):
            validate_manifest(
                self.manifest(("directory", sha256(b"directory"))), self.root
            )

    def test_rejects_byte_mismatches(self) -> None:
        (self.root / "file.bin").write_bytes(b"actual bytes")
        with self.assertRaisesRegex(ManifestValidationError, "SHA256 mismatch"):
            validate_manifest(
                self.manifest(("file.bin", sha256(b"different bytes"))), self.root
            )

    def test_cli_returns_zero_on_pass_and_two_on_validation_failure(self) -> None:
        evidence = self.root / "file.bin"
        evidence.write_bytes(b"cli bytes")
        manifest_path = self.root / "manifest.json"
        manifest_path.write_text(
            json.dumps(self.manifest(("file.bin", sha256(b"cli bytes")))),
            encoding="utf-8",
        )

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(main([str(manifest_path), "--root", str(self.root)]), 0)
        self.assertIn("validated 1 evidence file(s)", stdout.getvalue())

        manifest_path.write_text(
            json.dumps(self.manifest(("file.bin", "0" * 64))), encoding="utf-8"
        )
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(main([str(manifest_path), "--root", str(self.root)]), 2)
        self.assertIn("validation failed:", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
