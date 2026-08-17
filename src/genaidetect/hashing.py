"""Content hashing utilities.

A SHA-256 content digest is computed for every input (spec 5.2). Hashes may be
sensitive correlation identifiers, so callers can request a truncated,
non-reversible display form and logging of hashes is configurable elsewhere.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

_CHUNK = 1024 * 1024  # 1 MiB streaming chunks keep memory bounded for large files.


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Stream ``path`` and return its hex SHA-256 digest without loading it all."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def short_digest(hexdigest: str, length: int = 12) -> str:
    """Return a short, non-reversible prefix of a hex digest for display/logs."""
    return hexdigest[: max(4, length)]
