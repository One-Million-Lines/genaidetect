"""Byte-signature media-type detection.

The specification is emphatic that the *actual* media type must be determined
from bytes, not from a filename or a client-supplied ``Content-Type`` (spec 5.2,
12.2 "reject type confusion"). This module is a small, dependency-free,
fully-testable sniffer covering the formats the bundled detectors care about.

Filenames are never trusted for type decisions and never used as filesystem
paths; a declared type is only consulted as a last resort and recorded as such.
"""

from __future__ import annotations

from enum import StrEnum

DEFAULT_MEDIA_TYPE = "application/octet-stream"
TEXT_MEDIA_TYPE = "text/plain"


class Modality(StrEnum):
    """Coarse content modality used for detector selection and reporting."""

    TEXT = "text"
    IMAGE = "image"
    AUDIO = "audio"
    VIDEO = "video"
    DOCUMENT = "document"
    UNKNOWN = "unknown"


def _sniff_riff(data: bytes) -> str | None:
    # RIFF containers put the concrete form at offset 8: WEBP, WAVE, AVI ...
    if len(data) < 12 or data[:4] != b"RIFF":
        return None
    form = data[8:12]
    return {
        b"WEBP": "image/webp",
        b"WAVE": "audio/wav",
        b"AVI ": "video/x-msvideo",
    }.get(form)


def _sniff_ftyp(data: bytes) -> str | None:
    # ISO base media format ("....ftyp<brand>"): mp4, mov, avif, heic ...
    if len(data) < 12 or data[4:8] != b"ftyp":
        return None
    brand = data[8:12]
    image_brands = {b"avif", b"avis", b"heic", b"heix", b"mif1", b"msf1", b"heif"}
    if brand in image_brands:
        return "image/avif" if brand.startswith(b"avi") else "image/heic"
    if brand in {b"qt  "}:
        return "video/quicktime"
    return "video/mp4"


# Ordered list of (signature-at-offset-0, media type). Longer / more specific
# signatures must come before shorter ones that could otherwise shadow them.
_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"BM", "image/bmp"),
    (b"II*\x00", "image/tiff"),
    (b"MM\x00*", "image/tiff"),
    (b"fLaC", "audio/flac"),
    (b"OggS", "audio/ogg"),
    (b"ID3", "audio/mpeg"),
    (b"\xff\xfb", "audio/mpeg"),
    (b"\xff\xf3", "audio/mpeg"),
    (b"\xff\xf2", "audio/mpeg"),
    (b"\x1aE\xdf\xa3", "video/webm"),  # EBML: Matroska / WebM
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
)


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # Reject if there are NUL bytes or an excess of control characters.
    if "\x00" in text:
        return False
    control = sum(1 for ch in text if ord(ch) < 0x20 and ch not in "\t\n\r\f")
    return control / len(text) < 0.05


def sniff_media_type(data: bytes) -> str | None:
    """Return a media type inferred purely from the leading bytes, or ``None``."""
    for signature, media_type in _MAGIC:
        if data.startswith(signature):
            return media_type
    for sniffer in (_sniff_riff, _sniff_ftyp):
        found = sniffer(data)
        if found is not None:
            return found
    if _looks_like_text(data):
        return TEXT_MEDIA_TYPE
    return None


def detect_media_type(
    data: bytes,
    *,
    declared: str | None = None,
    prefer_text: bool = False,
) -> tuple[str, str]:
    """Detect the media type of ``data``.

    Returns ``(media_type, basis)`` where ``basis`` is one of ``"bytes"``,
    ``"declared"`` or ``"default"``, describing how the type was determined. Byte
    sniffing always wins over a declared type to prevent type-confusion attacks.
    """
    sniffed = sniff_media_type(data)
    if sniffed is not None:
        return sniffed, "bytes"
    if prefer_text and _looks_like_text(data):
        return TEXT_MEDIA_TYPE, "bytes"
    if declared:
        return declared, "declared"
    return DEFAULT_MEDIA_TYPE, "default"


def modality_for(media_type: str) -> Modality:
    """Map a concrete media type to its coarse :class:`Modality`."""
    top, _, _ = media_type.partition("/")
    if top == "text":
        return Modality.TEXT
    if top == "image":
        return Modality.IMAGE
    if top == "audio":
        return Modality.AUDIO
    if top == "video":
        return Modality.VIDEO
    if media_type in {"application/pdf", "application/zip"}:
        return Modality.DOCUMENT
    return Modality.UNKNOWN
