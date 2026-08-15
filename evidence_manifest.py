#!/usr/bin/env python3
"""Read-only validation of evidence manifests against a caller-supplied root."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Optional, Sequence, Tuple

_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_READ_SIZE = 1024 * 1024


class ManifestValidationError(ValueError):
    """Raised when a manifest or one of its evidence files is invalid."""


@dataclass(frozen=True)
class ValidatedEvidence:
    """A successfully verified evidence file."""

    path: str
    sha256: str
    size: int


@dataclass(frozen=True)
class _ManifestEntry:
    path: str
    sha256: str
    relative_path: PurePosixPath


def _resolve_root(root: Path) -> Path:
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise ManifestValidationError(
            "evidence root does not exist or cannot be resolved: {!r}".format(str(root))
        ) from exc

    if not resolved.is_dir():
        raise ManifestValidationError(
            "evidence root is not a directory: {!r}".format(str(root))
        )
    return resolved


def _load_manifest(manifest_path: Path) -> Any:
    try:
        with manifest_path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestValidationError(
            "cannot read JSON manifest {!r}: {}".format(str(manifest_path), exc)
        ) from exc


def _validate_relative_path(value: Any, index: int) -> PurePosixPath:
    label = "evidence[{}].path".format(index)
    if not isinstance(value, str) or not value:
        raise ManifestValidationError("{} must be a non-empty string".format(label))
    if "\x00" in value:
        raise ManifestValidationError("{} contains a null byte".format(label))

    posix_path = PurePosixPath(value)
    windows_path = PureWindowsPath(value)
    if posix_path.is_absolute() or windows_path.is_absolute() or windows_path.drive:
        raise ManifestValidationError(
            "absolute or drive-qualified path is not allowed: {!r}".format(value)
        )
    if "\\" in value:
        raise ManifestValidationError(
            "evidence path must use forward slashes: {!r}".format(value)
        )
    if ".." in posix_path.parts:
        raise ManifestValidationError(
            "path traversal is not allowed: {!r}".format(value)
        )
    if not posix_path.parts or posix_path.as_posix() != value:
        raise ManifestValidationError(
            "evidence path must be canonical and relative: {!r}".format(value)
        )
    return posix_path


def _parse_entries(document: Any) -> Tuple[_ManifestEntry, ...]:
    if not isinstance(document, dict) or set(document) != {"evidence"}:
        raise ManifestValidationError(
            "manifest must be an object containing exactly the 'evidence' key"
        )

    raw_entries = document["evidence"]
    if not isinstance(raw_entries, list):
        raise ManifestValidationError("manifest 'evidence' value must be an array")

    entries = []
    seen_paths = set()
    for index, raw_entry in enumerate(raw_entries):
        if not isinstance(raw_entry, dict) or set(raw_entry) != {"path", "sha256"}:
            raise ManifestValidationError(
                "evidence[{}] must contain exactly 'path' and 'sha256'".format(index)
            )

        relative_path = _validate_relative_path(raw_entry["path"], index)
        path = relative_path.as_posix()
        if path in seen_paths:
            raise ManifestValidationError("duplicate evidence path: {!r}".format(path))
        seen_paths.add(path)

        expected_hash = raw_entry["sha256"]
        if not isinstance(expected_hash, str) or _SHA256_RE.fullmatch(expected_hash) is None:
            raise ManifestValidationError(
                "evidence[{}].sha256 must be exactly 64 lowercase hexadecimal characters".format(
                    index
                )
            )

        entries.append(_ManifestEntry(path, expected_hash, relative_path))

    return tuple(sorted(entries, key=lambda entry: entry.path))


def _resolve_evidence_path(root: Path, entry: _ManifestEntry) -> Path:
    candidate = root.joinpath(*entry.relative_path.parts)
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ManifestValidationError(
            "missing evidence file: {!r}".format(entry.path)
        ) from exc
    except OSError as exc:
        raise ManifestValidationError(
            "cannot resolve evidence path {!r}: {}".format(entry.path, exc)
        ) from exc

    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ManifestValidationError(
            "evidence path escapes the supplied root: {!r}".format(entry.path)
        ) from exc

    if not resolved.is_file():
        raise ManifestValidationError(
            "evidence path is not a regular file: {!r}".format(entry.path)
        )
    return resolved


def _hash_file(path: Path, display_path: str) -> Tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(_READ_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
    except OSError as exc:
        raise ManifestValidationError(
            "cannot read evidence file {!r}: {}".format(display_path, exc)
        ) from exc
    return digest.hexdigest(), size


def validate_manifest(manifest_path: Path, root: Path) -> Tuple[ValidatedEvidence, ...]:
    """Validate *manifest_path* against *root* and return path-sorted records.

    The function only reads the manifest and evidence files. Any validation problem
    raises :class:`ManifestValidationError`.
    """

    resolved_root = _resolve_root(Path(root))
    document = _load_manifest(Path(manifest_path))
    entries = _parse_entries(document)

    validated = []
    for entry in entries:
        evidence_path = _resolve_evidence_path(resolved_root, entry)
        actual_hash, size = _hash_file(evidence_path, entry.path)
        if not hmac.compare_digest(actual_hash, entry.sha256):
            raise ManifestValidationError(
                "byte mismatch for {!r}: expected {}, got {}".format(
                    entry.path, entry.sha256, actual_hash
                )
            )
        validated.append(ValidatedEvidence(entry.path, actual_hash, size))

    return tuple(validated)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a JSON evidence manifest without modifying any files."
    )
    parser.add_argument("manifest", type=Path, help="path to the JSON manifest")
    parser.add_argument(
        "--root",
        required=True,
        type=Path,
        help="root directory against which evidence paths are resolved",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        records = validate_manifest(args.manifest, args.root)
    except ManifestValidationError as exc:
        print("validation failed: {}".format(exc), file=sys.stderr)
        return 2

    for record in records:
        print("{}  {}".format(record.sha256, record.path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
