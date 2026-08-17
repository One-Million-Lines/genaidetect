"""Orchestrator tests: digest, mime, limits, selection, timeouts, partial failure."""

from __future__ import annotations

import asyncio

import pytest

from genaidetect.config import Settings
from genaidetect.detectors.base import DetectorSkip
from genaidetect.detectors.detector_registry import DetectorRegistry
from genaidetect.errors import ContentTooLargeError
from genaidetect.mime import Modality
from genaidetect.models import (
    AnalysisContext,
    CheckStatus,
    ContentInput,
    Decision,
    EvidenceClass,
    SignalStrength,
    SignalSupports,
)
from genaidetect.orchestrator import (
    Orchestrator,
    build_bytes_input,
    build_text_input,
)
from tests.conftest import FakeDetector, make_signal


def _orch(detectors: list) -> Orchestrator:
    return Orchestrator(
        Settings(),
        detector_registry=DetectorRegistry.from_instances(detectors),
        provider_registry=DetectorRegistry.from_instances([]),
    )


def _text_content(text: str = "some sample text for analysis") -> ContentInput:
    return ContentInput(
        modality=Modality.TEXT,
        media_type="text/plain",
        size_bytes=len(text.encode()),
        sha256="a" * 64,
        text=text,
    )


def _run(orch: Orchestrator, content: ContentInput, **ctx_kwargs):
    ctx = AnalysisContext(**ctx_kwargs)
    return asyncio.run(orch.run(content, ctx))


def test_verified_provenance_flows_to_decision() -> None:
    signal = make_signal(
        evidence_class=EvidenceClass.SIGNED_PROVENANCE,
        supports=SignalSupports.SYNTHETIC_GENERATION,
        strength=SignalStrength.VERIFIED,
        detector_id="fakeprov",
        manifest_state="trusted",
    )
    det = FakeDetector(
        "fakeprov", signals=[signal], evidence_class=EvidenceClass.SIGNED_PROVENANCE
    )
    result = _run(_orch([det]), _text_content())
    assert result.decision == Decision.VERIFIED_PROVIDER_GENERATED
    assert result.input.sha256 == "a" * 64
    completed = [c for c in result.checks if c.status == CheckStatus.COMPLETED]
    assert completed and completed[0].detector_id == "fakeprov"


def test_detector_timeout_recorded_as_check() -> None:
    det = FakeDetector("slow", sleep=0.3)
    result = _run(_orch([det]), _text_content(), per_detector_timeout_s=0.05)
    check = next(c for c in result.checks if c.detector_id == "slow")
    assert check.status == CheckStatus.TIMEOUT
    # A timeout is not a crash; the analysis still completes.
    assert result.decision in {Decision.INCONCLUSIVE, Decision.NO_SUPPORTED_SIGNAL}


def test_detector_error_isolated() -> None:
    good = make_signal(
        evidence_class=EvidenceClass.SIGNED_PROVENANCE,
        supports=SignalSupports.SYNTHETIC_GENERATION,
        strength=SignalStrength.VERIFIED,
        detector_id="good",
        manifest_state="trusted",
    )
    detectors = [
        FakeDetector("boom", error=ValueError("kaboom")),
        FakeDetector("good", signals=[good], evidence_class=EvidenceClass.SIGNED_PROVENANCE),
    ]
    result = _run(_orch(detectors), _text_content())
    # One detector failing does not sink the whole analysis.
    boom = next(c for c in result.checks if c.detector_id == "boom")
    assert boom.status == CheckStatus.ERROR
    assert "kaboom" in boom.detail
    assert result.decision == Decision.VERIFIED_PROVIDER_GENERATED


def test_detector_skip_reason_preserved() -> None:
    det = FakeDetector("skipper", skip=DetectorSkip("not_configured", "nope"))
    result = _run(_orch([det]), _text_content())
    check = next(c for c in result.checks if c.detector_id == "skipper")
    assert check.status == CheckStatus.SKIPPED
    assert check.reason == "not_configured"


def test_disabled_by_default_not_auto_selected() -> None:
    det = FakeDetector("optin", enabled_by_default=False)
    result = _run(_orch([det]), _text_content())
    # Not requested and not enabled-by-default => never runs in auto mode.
    assert all(c.detector_id != "optin" for c in result.checks)


def test_explicit_request_runs_optin_detector() -> None:
    det = FakeDetector("optin", enabled_by_default=False)
    result = _run(_orch([det]), _text_content(), requested_detectors=("optin",))
    assert any(c.detector_id == "optin" for c in result.checks)


def test_requested_missing_detector_recorded() -> None:
    result = _run(_orch([]), _text_content(), requested_detectors=("ghost",))
    check = next(c for c in result.checks if c.detector_id == "ghost")
    assert check.status == CheckStatus.SKIPPED
    assert check.reason == "detector_not_installed"


def test_concurrent_execution_is_not_serialized() -> None:
    # Two 0.2s detectors should finish in well under 0.4s if run concurrently.
    import time

    detectors = [FakeDetector("a", sleep=0.2), FakeDetector("b", sleep=0.2)]
    start = time.perf_counter()
    _run(_orch(detectors), _text_content(), per_detector_timeout_s=1.0)
    assert time.perf_counter() - start < 0.38


def test_text_size_limit() -> None:
    settings = Settings()
    settings.analysis.max_text_codepoints = 10
    with pytest.raises(ContentTooLargeError):
        build_text_input("x" * 11, settings)


def test_bytes_size_limit() -> None:
    settings = Settings()
    settings.server.max_upload_bytes = 8
    with pytest.raises(ContentTooLargeError):
        build_bytes_input(b"x" * 9, settings)


def test_filename_is_sanitized_and_pathless() -> None:
    settings = Settings()
    content = build_bytes_input(
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 16,
        settings,
        filename="../../etc/passwd.png",
    )
    # Path separators stripped; only a safe basename hint remains.
    assert content.filename_hint is not None
    assert "/" not in content.filename_hint
    assert ".." not in content.filename_hint


def test_media_type_detected_from_bytes_not_extension() -> None:
    settings = Settings()
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    content = build_bytes_input(png, settings, filename="lie.txt")
    assert content.media_type == "image/png"
    assert content.modality == Modality.IMAGE
