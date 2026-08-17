"""MIME byte-signature detection and modality mapping tests."""

from __future__ import annotations

import pytest

from genaidetect.mime import (
    DEFAULT_MEDIA_TYPE,
    Modality,
    detect_media_type,
    modality_for,
    sniff_media_type,
)

PNG = bytes.fromhex("89504e470d0a1a0a") + b"\x00" * 8
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF"
GIF = b"GIF89a" + b"\x00" * 8
PDF = b"%PDF-1.7\n..."
WEBP = b"RIFF\x00\x00\x00\x00WEBPVP8 "
WAV = b"RIFF\x00\x00\x00\x00WAVEfmt "
MP4 = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 8
OGG = b"OggS\x00\x02"
FLAC = b"fLaC\x00\x00"


@pytest.mark.parametrize(
    "data,expected",
    [
        (PNG, "image/png"),
        (JPEG, "image/jpeg"),
        (GIF, "image/gif"),
        (PDF, "application/pdf"),
        (WEBP, "image/webp"),
        (WAV, "audio/wav"),
        (MP4, "video/mp4"),
        (OGG, "audio/ogg"),
        (FLAC, "audio/flac"),
    ],
)
def test_sniff_known_signatures(data: bytes, expected: str) -> None:
    assert sniff_media_type(data) == expected


def test_sniff_avif_and_heic() -> None:
    avif = b"\x00\x00\x00\x18ftypavif" + b"\x00" * 8
    heic = b"\x00\x00\x00\x18ftypheic" + b"\x00" * 8
    assert sniff_media_type(avif) == "image/avif"
    assert sniff_media_type(heic) == "image/heic"


def test_text_detection() -> None:
    assert sniff_media_type(b"just some ascii text") == "text/plain"
    assert sniff_media_type("unicode: café ☕".encode()) == "text/plain"


def test_binary_with_nul_is_not_text() -> None:
    assert sniff_media_type(b"text\x00\x00binary") is None


def test_type_confusion_bytes_win_over_declared() -> None:
    # A PNG declared as JSON must be detected as PNG (spec 12.2 reject confusion).
    media_type, basis = detect_media_type(PNG, declared="application/json")
    assert media_type == "image/png"
    assert basis == "bytes"


def test_declared_used_only_when_unsniffable() -> None:
    blob = b"\x01\x02\x03\x04\x05nonsense-binary\xff"
    media_type, basis = detect_media_type(blob, declared="application/x-custom")
    assert media_type == "application/x-custom"
    assert basis == "declared"


def test_default_when_no_declared() -> None:
    blob = b"\x01\x02\x03\x04\xff\xfe"
    media_type, basis = detect_media_type(blob)
    assert media_type == DEFAULT_MEDIA_TYPE
    assert basis == "default"


@pytest.mark.parametrize(
    "media_type,modality",
    [
        ("text/plain", Modality.TEXT),
        ("image/png", Modality.IMAGE),
        ("audio/mpeg", Modality.AUDIO),
        ("video/mp4", Modality.VIDEO),
        ("application/pdf", Modality.DOCUMENT),
        ("application/octet-stream", Modality.UNKNOWN),
    ],
)
def test_modality_mapping(media_type: str, modality: Modality) -> None:
    assert modality_for(media_type) == modality
