# Evidence manifest validator

This repository contains the research-only implementation for treatment
`d017_chatgpt_sol_pro_github_disposable_successor_20260815T162517Z`, preregistered
with SHA-256 `5102f50f8f9502bb3e567d244b4563b7539f3ecf538018438007e5f992ff521f`.

The validator uses only the Python 3 standard library. It performs no network
access and never writes to the manifest, the evidence root, or evidence files.

## Manifest format

A manifest is a UTF-8 JSON object with exactly one `evidence` array. Each entry
contains exactly a relative `path` and a lowercase SHA-256 value:

```json
{
  "evidence": [
    {
      "path": "capture/empty.bin",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  ]
}
```

Paths use `/` separators and must be canonical, relative paths. Absolute or
drive-qualified paths, `..` traversal, duplicate paths, and non-canonical forms
such as `./file` are rejected. Resolved files must remain under the supplied
root, exist, and be regular files. Every file is read as bytes and compared with
the declared SHA-256 digest.

## Python API

```python
from pathlib import Path

from evidence_manifest import validate_manifest

records = validate_manifest(Path("manifest.json"), Path("evidence-root"))
for record in records:
    print(record.path, record.sha256, record.size)
```

The returned immutable tuple is sorted by manifest path. Validation failures
raise `ManifestValidationError`.

## Read-only CLI

```text
python evidence_manifest.py --root evidence-root manifest.json
```

Successful validation prints one path-sorted line per file:

```text
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  capture/empty.bin
```

Exit status is `0` when every entry passes and `2` on validation failure. Error
details are written to standard error.

## Tests

Run the self-contained standard-library test suite from the repository root:

```text
python -m unittest -v test_evidence_manifest.py
```

The tests create isolated temporary directories and cover a passing manifest,
deterministic sorting, CLI exit behavior, absolute paths, traversal, duplicate
paths, malformed hashes, missing files, non-files, and byte mismatches.
