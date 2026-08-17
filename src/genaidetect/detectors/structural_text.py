"""Structural text inspection detector.

Detects *structural markers* in text — invisible Unicode, zero-width characters,
bidirectional control characters, steganographic variation selectors / tag
characters, private-use code points and unusual whitespace.

**These are informational only.** Per spec 4.1 and 5.6, structural markers must
never be treated as proof of AI generation and must never emit
``verified_provider_generated`` or ``watermark_detected``. Some AI pipelines and
some watermark-removal / prompt-injection tools use invisible characters, but so
do many legitimate documents. Every signal here carries that limitation.

All reported code points are rendered as ``U+XXXX`` — raw invisible characters are
never echoed into logs or output (spec 5.3 "sanitize all extracted strings").
"""

from __future__ import annotations

import unicodedata

from genaidetect.detectors.base import BaseDetector
from genaidetect.models import (
    AnalysisContext,
    ContentInput,
    DetectorManifest,
    EvidenceClass,
    ExecutionLocation,
    MinInput,
    Modality,
    PrivacyPosture,
    Signal,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)

_RULESET_VERSION = "2026-08-17"

# Explicit code points that are individually notable.
_ZERO_WIDTH = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E})
_BIDI_CONTROL = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)
# Whitespace we treat as ordinary and never flag.
_ORDINARY_WHITESPACE = frozenset({0x09, 0x0A, 0x0D, 0x0C, 0x0B, 0x20})


def _bucket(codepoint: int) -> str | None:
    """Classify a single code point into a marker bucket, or ``None`` if benign."""
    if codepoint in _ZERO_WIDTH:
        return "zero_width"
    if codepoint in _BIDI_CONTROL:
        return "bidi_control"
    if 0xFE00 <= codepoint <= 0xFE0F or 0xE0100 <= codepoint <= 0xE01EF:
        return "variation_selector"
    if 0xE0000 <= codepoint <= 0xE007F:
        return "tag_characters"

    category = unicodedata.category(chr(codepoint))
    if category == "Zs" and codepoint not in _ORDINARY_WHITESPACE:
        return "unusual_whitespace"
    if category == "Cf":
        return "other_format"
    if category == "Co":
        return "private_use"
    if category == "Cc" and codepoint not in _ORDINARY_WHITESPACE:
        return "control"
    return None


# Buckets that are genuinely suspicious vs. merely-worth-reporting whitespace.
_STRONGLY_NOTABLE = frozenset(
    {"zero_width", "bidi_control", "variation_selector", "tag_characters",
     "private_use", "control", "other_format"}
)

_LIMITATIONS = [
    "Structural markers are informational only and are not proof of AI generation.",
    "Invisible or unusual characters occur in many legitimate documents and can "
    "also be inserted or removed by non-AI tools.",
]


class StructuralTextDetector(BaseDetector):
    """Reports invisible/unusual Unicode structure in text as informational signals."""

    manifest = DetectorManifest(
        id="structural_text",
        version="1.0.0",
        display_name="Structural text inspection",
        description=(
            "Flags invisible Unicode, zero-width characters, bidirectional controls "
            "and steganographic code points. Informational only — never proof of AI."
        ),
        evidence_class=EvidenceClass.STRUCTURAL_MARKER,
        modalities=[Modality.TEXT],
        execution=ExecutionLocation.LOCAL,
        privacy=PrivacyPosture.ON_DEVICE,
        min_input=MinInput(min_text_codepoints=1, note="Any non-empty text."),
        enabled_by_default=True,
        ruleset_version=_RULESET_VERSION,
    )

    async def analyze(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]:
        text = content.text
        if text is None:
            try:
                text = content.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                return []
        if not text:
            return []

        counts: dict[str, int] = {}
        examples: dict[str, list[str]] = {}
        for char in text:
            bucket = _bucket(ord(char))
            if bucket is None:
                continue
            counts[bucket] = counts.get(bucket, 0) + 1
            codepoint = f"U+{ord(char):04X}"
            samples = examples.setdefault(bucket, [])
            if codepoint not in samples and len(samples) < 8:
                samples.append(codepoint)

        if not counts:
            return []

        strongly = sum(counts[b] for b in counts if b in _STRONGLY_NOTABLE)
        details: dict[str, object] = {"marker_counts": counts}
        if context.include_details:
            details["code_points"] = examples
            details["total_marker_chars"] = sum(counts.values())

        # Suspicious buckets carry more weight than lone unusual whitespace,
        # but this class of evidence is *always* informational (never proof).
        strength = SignalStrength.WEAK if strongly else SignalStrength.INFORMATIONAL

        return [
            Signal(
                evidence_class=EvidenceClass.STRUCTURAL_MARKER,
                supports=SignalSupports.NONE,
                detector=self.manifest.ref(),
                status=SignalStatus.DETECTED,
                strength=strength,
                details=details,
                limitations=list(_LIMITATIONS),
            )
        ]
