"""Validate a strict JSON evidence manifest against a local root directory."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import sys
from typing import Sequence


_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_CHUNK_SIZE = 1024 * 1024


class ManifestValidationError(ValueError):
    """Raised when a manifest or referenced evidence file is invalid."""


@dataclass(frozen=True, order=True)
class ValidatedEvidence:
    """A successfully validated evidence file."""

    path: str
    sha256: str
    size: int


def _manifest_path(value: object, index: int) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestValidationError(
            f"evidence[{index}].path must be a non-empty string"
        )
    if "\x00" in value:
        raise ManifestValidationError(f"evidence[{index}].path contains a NUL byte")
    if "\\" in value:
        raise ManifestValidationError(
            f"evidence[{index}].path must use forward slashes"
        )

    posix_path = PurePosixPath(value)
    windows_path = PureWindowsPath(value)
    if posix_path.is_absolute() or windows_path.is_absolute() or windows_path.drive:
        raise ManifestValidationError(
            f"evidence[{index}].path must be relative: {value!r}"
        )
    if ".." in posix_path.parts:
        raise ManifestValidationError(
            f"evidence[{index}].path contains path traversal: {value!r}"
        )

    normalized = posix_path.as_posix()
    if normalized in {"", "."}:
        raise ManifestValidationError(
            f"evidence[{index}].path must name a file"
        )
    return normalized


def _resolve_root(root: str | os.PathLike[str]) -> Path:
    try:
        resolved = Path(root).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ManifestValidationError(f"invalid evidence root: {exc}") from exc
    if not resolved.is_dir():
        raise ManifestValidationError(f"evidence root is not a directory: {resolved}")
    return resolved


def _inside_root(root: Path, relative_path: str) -> Path:
    candidate = root.joinpath(*PurePosixPath(relative_path).parts)
    try:
        resolved = candidate.resolve(strict=False)
        resolved.relative_to(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ManifestValidationError(
            f"path escapes evidence root: {relative_path!r}"
        ) from exc
    return resolved


def _hash_file(path: Path, relative_path: str) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(_CHUNK_SIZE):
                digest.update(chunk)
                size += len(chunk)
    except OSError as exc:
        raise ManifestValidationError(
            f"could not read evidence file {relative_path!r}: {exc}"
        ) from exc
    return digest.hexdigest(), size


def validate_manifest(
    manifest: object, root: str | os.PathLike[str]
) -> tuple[ValidatedEvidence, ...]:
    """Validate a decoded manifest against *root* and return path-sorted results."""

    if not isinstance(manifest, dict) or set(manifest) != {"evidence"}:
        raise ManifestValidationError(
            "manifest must be an object containing only an 'evidence' array"
        )
    entries = manifest["evidence"]
    if not isinstance(entries, list):
        raise ManifestValidationError("manifest 'evidence' must be an array")

    expected: list[tuple[str, str]] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256"}:
            raise ManifestValidationError(
                f"evidence[{index}] must contain only 'path' and 'sha256'"
            )
        relative_path = _manifest_path(entry["path"], index)
        expected_hash = entry["sha256"]
        if not isinstance(expected_hash, str) or not _SHA256_RE.fullmatch(
            expected_hash
        ):
            raise ManifestValidationError(
                f"evidence[{index}].sha256 must be 64 lowercase hexadecimal characters"
            )
        if relative_path in seen:
            raise ManifestValidationError(
                f"duplicate evidence path: {relative_path!r}"
            )
        seen.add(relative_path)
        expected.append((relative_path, expected_hash))

    resolved_root = _resolve_root(root)
    validated: list[ValidatedEvidence] = []
    for relative_path, expected_hash in sorted(expected):
        candidate = _inside_root(resolved_root, relative_path)
        if not candidate.exists():
            raise ManifestValidationError(
                f"evidence file is missing: {relative_path!r}"
            )
        if not candidate.is_file():
            raise ManifestValidationError(
                f"evidence path is not a file: {relative_path!r}"
            )
        actual_hash, size = _hash_file(candidate, relative_path)
        if actual_hash != expected_hash:
            raise ManifestValidationError(
                f"SHA256 mismatch for evidence file: {relative_path!r}"
            )
        validated.append(
            ValidatedEvidence(relative_path, actual_hash, size)
        )

    return tuple(validated)


def validate_manifest_file(
    manifest_path: str | os.PathLike[str], root: str | os.PathLike[str]
) -> tuple[ValidatedEvidence, ...]:
    """Load a UTF-8 JSON manifest and validate it against *root*."""

    try:
        with Path(manifest_path).open("r", encoding="utf-8") as stream:
            manifest = json.load(stream)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestValidationError(f"could not load manifest: {exc}") from exc
    return validate_manifest(manifest, root)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", help="path to the JSON manifest")
    parser.add_argument(
        "--root", required=True, help="root directory containing the evidence files"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        validated = validate_manifest_file(args.manifest, args.root)
    except ManifestValidationError as exc:
        print(f"validation failed: {exc}", file=sys.stderr)
        return 2

    print(f"validated {len(validated)} evidence file(s)")
    for item in validated:
        print(f"{item.path} {item.sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
