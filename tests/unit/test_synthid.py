"""SynthID Text detector tests: secret redaction, skip reasons, signal shape."""

from __future__ import annotations

import asyncio

import pytest

from genaidetect.detectors.base import DetectorSkip
from genaidetect.detectors.synthid_text import (
    SynthidTextDetector,
    build_watermark_signal,
    resolve_key_ref,
)
from genaidetect.mime import Modality
from genaidetect.models import (
    AnalysisContext,
    ContentInput,
    DetectorRef,
    EvidenceClass,
    SignalStatus,
    SignalSupports,
)


def _content(text: str) -> ContentInput:
    return ContentInput(
        modality=Modality.TEXT,
        media_type="text/plain",
        size_bytes=len(text.encode()),
        sha256="x" * 64,
        text=text,
    )


def test_skip_when_not_configured() -> None:
    det = SynthidTextDetector()
    ctx = AnalysisContext(detector_config={"synthid_text": {"configurations": []}})
    with pytest.raises(DetectorSkip) as exc:
        asyncio.run(det.analyze(_content("x" * 500), ctx))
    assert exc.value.reason == "not_configured"


def test_skip_when_too_short() -> None:
    det = SynthidTextDetector()
    ctx = AnalysisContext(
        detector_config={
            "synthid_text": {
                "configurations": [{"key_id": "k", "key_ref": "env:K", "tokenizer": "t"}]
            }
        }
    )
    with pytest.raises(DetectorSkip) as exc:
        asyncio.run(det.analyze(_content("short"), ctx))
    assert exc.value.reason == "content_too_short"


def test_resolve_key_ref_env(monkeypatch) -> None:
    monkeypatch.setenv("MY_WM_KEY", "supersecret")
    assert resolve_key_ref("env:MY_WM_KEY") == b"supersecret"
    assert resolve_key_ref("MY_WM_KEY") == b"supersecret"
    assert resolve_key_ref("env:DOES_NOT_EXIST") is None


def test_resolve_key_ref_file(tmp_path) -> None:
    key_file = tmp_path / "wm.key"
    key_file.write_bytes(b"filekey")
    assert resolve_key_ref(f"file:{key_file}") == b"filekey"


def test_build_signal_never_leaks_key() -> None:
    signal = build_watermark_signal(
        key_id="key-123",
        score=0.9,
        threshold=0.5,
        detector_ref=DetectorRef(id="synthid_text", version="0.1.0"),
    )
    assert signal.evidence_class == EvidenceClass.EMBEDDED_WATERMARK
    assert signal.status == SignalStatus.DETECTED
    assert signal.supports == SignalSupports.SYNTHETIC_GENERATION
    # Only the non-secret key_id is present; no key material anywhere.
    assert signal.details["key_id"] == "key-123"
    dumped = signal.model_dump_json()
    assert "supersecret" not in dumped
    assert "key_ref" not in dumped


def test_build_signal_below_threshold_not_detected() -> None:
    signal = build_watermark_signal(
        key_id="k",
        score=0.2,
        threshold=0.5,
        detector_ref=DetectorRef(id="synthid_text", version="0.1.0"),
    )
    assert signal.status == SignalStatus.NOT_DETECTED
    assert signal.supports == SignalSupports.NONE
