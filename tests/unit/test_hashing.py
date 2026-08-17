"""Hashing utility tests."""

from __future__ import annotations

import hashlib

from genaidetect.hashing import sha256_bytes, sha256_file, short_digest


def test_sha256_bytes_matches_hashlib() -> None:
    data = b"content to hash"
    assert sha256_bytes(data) == hashlib.sha256(data).hexdigest()


def test_sha256_file(tmp_path) -> None:
    path = tmp_path / "blob.bin"
    data = b"x" * (1024 * 1024 + 7)  # exercises the streaming chunk boundary
    path.write_bytes(data)
    assert sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_short_digest_prefix() -> None:
    digest = "a" * 64
    assert short_digest(digest, 12) == "a" * 12
    # Never returns fewer than 4 characters.
    assert len(short_digest(digest, 1)) == 4
