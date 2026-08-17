"""Structural text detector tests (invisible Unicode, informational only)."""

from __future__ import annotations

import asyncio

from genaidetect.detectors.structural_text import StructuralTextDetector
from genaidetect.mime import Modality
from genaidetect.models import (
    AnalysisContext,
    ContentInput,
    EvidenceClass,
    SignalStrength,
    SignalSupports,
)


def _analyze(text: str, include_details: bool = True):
    det = StructuralTextDetector()
    ctx = AnalysisContext(include_details=include_details)
    content = ContentInput(
        modality=Modality.TEXT,
        media_type="text/plain",
        size_bytes=len(text.encode()),
        sha256="x" * 64,
        text=text,
    )
    return asyncio.run(det.analyze(content, ctx))


def test_clean_text_produces_no_signal() -> None:
    assert _analyze("A perfectly normal sentence.") == []


def test_zero_width_detected() -> None:
    signals = _analyze("hello\u200bworld")
    assert len(signals) == 1
    signal = signals[0]
    assert signal.evidence_class == EvidenceClass.STRUCTURAL_MARKER
    assert signal.supports == SignalSupports.NONE  # informational only
    assert signal.details["marker_counts"]["zero_width"] == 1


def test_bidi_control_detected_as_weak() -> None:
    signals = _analyze("normal\u202eevil")
    assert signals[0].strength == SignalStrength.WEAK
    assert "bidi_control" in signals[0].details["marker_counts"]


def test_unusual_whitespace_is_informational() -> None:
    # A lone non-breaking space is worth reporting but only informational.
    signals = _analyze("a\u00a0b")
    assert signals[0].strength == SignalStrength.INFORMATIONAL
    assert "unusual_whitespace" in signals[0].details["marker_counts"]


def test_never_claims_ai_generation() -> None:
    signals = _analyze("secret\u200b\u200b\u202edata")
    signal = signals[0]
    # A structural marker must never support synthetic generation.
    assert signal.supports != SignalSupports.SYNTHETIC_GENERATION
    assert any("not proof of AI" in lim for lim in signal.limitations)


def test_code_points_reported_as_hex_not_raw() -> None:
    signals = _analyze("x\u200by")
    codes = signals[0].details["code_points"]["zero_width"]
    assert codes == ["U+200B"]
    # Ensure no raw invisible characters leak into the details.
    assert all(cp.startswith("U+") for group in
               signals[0].details["code_points"].values() for cp in group)


def test_details_omitted_when_not_requested() -> None:
    signals = _analyze("x\u200by", include_details=False)
    assert "code_points" not in signals[0].details
    assert "marker_counts" in signals[0].details
