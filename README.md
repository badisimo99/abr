# Evidence manifest validator

`evidence_manifest.py` validates that local evidence files match a strict JSON
manifest. It uses only the Python 3 standard library and performs no network or
write operations.

## Manifest schema

The top-level object must contain exactly one `evidence` array. Every array item
must contain exactly a relative POSIX `path` and a lowercase `sha256` value:

```json
{
  "evidence": [
    {
      "path": "captures/request.bin",
      "sha256": "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
    }
  ]
}
```

Each SHA256 value must contain exactly 64 lowercase hexadecimal characters.
Paths use forward slashes and are interpreted relative to the caller-supplied
evidence root. Duplicate normalized paths are invalid.

## Python API

```python
from evidence_manifest import validate_manifest, validate_manifest_file

validated = validate_manifest_file("manifest.json", root="evidence")
for item in validated:
    print(item.path, item.sha256, item.size)
```

`validate_manifest_file(manifest_path, root)` loads UTF-8 JSON, while
`validate_manifest(manifest, root)` accepts an already-decoded JSON value. Both
return a tuple of immutable `ValidatedEvidence(path, sha256, size)` values sorted
by normalized path. All validation failures raise `ManifestValidationError`.

## Command line

The CLI is read-only:

```console
python3 evidence_manifest.py MANIFEST.json --root EVIDENCE_ROOT
```

Successful validation prints a summary followed by path-sorted `path sha256`
lines.

| Exit code | Meaning |
| --- | --- |
| `0` | Every manifest entry passed validation. |
| `2` | The manifest, root, path, file type, file bytes, or CLI usage was invalid. |

## Safety boundary

The validator reads only the supplied manifest and evidence files and never uses
the network. It fails closed on native or Windows-style absolute paths, `..`
traversal, normalized duplicate paths, malformed hashes, missing files,
non-files, SHA256 byte mismatches, and symbolic links that resolve outside the
root. The root must already exist and be a directory.

The manifest is an integrity claim, not an authenticity mechanism: callers must
obtain and protect it separately. Validation is a point-in-time check; callers
that require a stable result must prevent concurrent replacement of the manifest,
root, or evidence files during and after validation.

## Tests

Run the focused standard-library test suite exactly as follows:

```console
python3 -m unittest -v test_evidence_manifest.py
```
