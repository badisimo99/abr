from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from evidence_manifest import ManifestValidationError, main, validate_manifest


class EvidenceManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def _write_evidence(self, relative_path: str, content: bytes) -> str:
        path = self.root.joinpath(*relative_path.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return hashlib.sha256(content).hexdigest()

    def _write_manifest(self, entries: list[dict[str, str]]) -> Path:
        manifest = self.root / "manifest.json"
        manifest.write_text(
            json.dumps({"evidence": entries}, indent=2) + "\n",
            encoding="utf-8",
        )
        return manifest

    def _assert_validation_failure(
        self, entries: list[dict[str, str]], expected_message: str
    ) -> None:
        manifest = self._write_manifest(entries)
        with self.assertRaises(ManifestValidationError) as caught:
            validate_manifest(manifest, self.root)
        self.assertIn(expected_message, str(caught.exception))

    def test_pass_is_path_sorted_and_cli_exits_zero(self) -> None:
        z_hash = self._write_evidence("z.txt", b"last\n")
        a_hash = self._write_evidence("a/data.bin", b"first\x00bytes")
        manifest = self._write_manifest(
            [
                {"path": "z.txt", "sha256": z_hash},
                {"path": "a/data.bin", "sha256": a_hash},
            ]
        )

        records = validate_manifest(manifest, self.root)
        self.assertEqual(["a/data.bin", "z.txt"], [record.path for record in records])
        self.assertEqual([a_hash, z_hash], [record.sha256 for record in records])
        self.assertEqual(
            [len(b"first\x00bytes"), len(b"last\n")],
            [record.size for record in records],
        )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = main(["--root", str(self.root), str(manifest)])

        self.assertEqual(0, exit_code)
        self.assertEqual("", stderr.getvalue())
        self.assertEqual(
            "{}  a/data.bin\n{}  z.txt\n".format(a_hash, z_hash),
            stdout.getvalue(),
        )

    def test_rejects_absolute_paths(self) -> None:
        for unsafe_path in ("/absolute/evidence.txt", r"C:\absolute\evidence.txt"):
            with self.subTest(path=unsafe_path):
                self._assert_validation_failure(
                    [{"path": unsafe_path, "sha256": "0" * 64}],
                    "absolute or drive-qualified path",
                )

    def test_rejects_traversal(self) -> None:
        for unsafe_path in ("../outside.txt", "nested/../../outside.txt"):
            with self.subTest(path=unsafe_path):
                self._assert_validation_failure(
                    [{"path": unsafe_path, "sha256": "0" * 64}],
                    "path traversal",
                )

    def test_rejects_duplicate_paths(self) -> None:
        self._assert_validation_failure(
            [
                {"path": "same.bin", "sha256": "0" * 64},
                {"path": "same.bin", "sha256": "0" * 64},
            ],
            "duplicate evidence path",
        )

    def test_rejects_malformed_hashes(self) -> None:
        for malformed_hash in ("A" * 64, "0" * 63, "g" * 64):
            with self.subTest(sha256=malformed_hash):
                self._assert_validation_failure(
                    [{"path": "evidence.bin", "sha256": malformed_hash}],
                    "64 lowercase hexadecimal characters",
                )

    def test_rejects_missing_files(self) -> None:
        self._assert_validation_failure(
            [{"path": "missing.bin", "sha256": "0" * 64}],
            "missing evidence file",
        )

    def test_rejects_non_files(self) -> None:
        (self.root / "directory").mkdir()
        self._assert_validation_failure(
            [{"path": "directory", "sha256": "0" * 64}],
            "not a regular file",
        )

    def test_rejects_byte_mismatches(self) -> None:
        self._write_evidence("changed.bin", b"actual bytes")
        self._assert_validation_failure(
            [{"path": "changed.bin", "sha256": "0" * 64}],
            "byte mismatch",
        )

    def test_cli_exits_two_on_validation_failure(self) -> None:
        manifest = self._write_manifest(
            [{"path": "missing.bin", "sha256": "0" * 64}]
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = main(["--root", str(self.root), str(manifest)])

        self.assertEqual(2, exit_code)
        self.assertEqual("", stdout.getvalue())
        self.assertIn("validation failed: missing evidence file", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
