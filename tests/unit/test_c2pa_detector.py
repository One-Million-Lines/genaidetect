"""C2PA detector tests using a fake c2pa binding injected into sys.modules.

These exercise the detector's ``analyze``/``health`` paths (reader creation, JSON
parsing, no-manifest handling, malformed handling) without installing the heavy
Rust-backed ``c2pa-python`` binding.
"""

from __future__ import annotations

import asyncio
import json
import sys
import types

import pytest

from genaidetect.detectors.base import DetectorSkip
from genaidetect.detectors.c2pa import C2paDetector
from genaidetect.mime import Modality
from genaidetect.models import (
    AnalysisContext,
    ContentInput,
    HealthStatus,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)
from tests.conftest import c2pa_store


def _png() -> ContentInput:
    return ContentInput(
        modality=Modality.IMAGE,
        media_type="image/png",
        size_bytes=16,
        sha256="a" * 64,
        data=b"\x89PNG\r\n\x1a\n" + b"\x00" * 8,
    )


def _install_fake_c2pa(monkeypatch, *, json_payload=None, raise_on_read=None) -> None:
    module = types.ModuleType("c2pa")

    class _Reader:
        def __init__(self, media_type, stream):
            if raise_on_read is not None:
                raise raise_on_read

        def json(self):
            return json.dumps(json_payload)

    module.Reader = _Reader  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "c2pa", module)


def test_trusted_ai_via_fake_binding(monkeypatch) -> None:
    _install_fake_c2pa(monkeypatch, json_payload=c2pa_store(validation_state="Trusted"))
    det = C2paDetector()
    ctx = AnalysisContext(include_details=True, detector_config={"c2pa": {"verify_trust": True}})
    signals = asyncio.run(det.analyze(_png(), ctx))
    assert len(signals) == 1
    signal = signals[0]
    assert signal.supports == SignalSupports.SYNTHETIC_GENERATION
    assert signal.strength == SignalStrength.VERIFIED
    # Provider is passed via the internal channel for the orchestrator to promote.
    assert signal.details.get("_provider", {}).get("id") == "openai"


def test_no_manifest_returns_empty(monkeypatch) -> None:
    _install_fake_c2pa(
        monkeypatch, raise_on_read=RuntimeError("No claim found in asset")
    )
    det = C2paDetector()
    ctx = AnalysisContext(detector_config={"c2pa": {}})
    # Absent manifest is a completed check that found nothing (empty list, no skip).
    assert asyncio.run(det.analyze(_png(), ctx)) == []


def test_malformed_manifest_becomes_error_signal(monkeypatch) -> None:
    _install_fake_c2pa(
        monkeypatch, raise_on_read=ValueError("corrupt JUMBF box structure!!")
    )
    det = C2paDetector()
    ctx = AnalysisContext(detector_config={"c2pa": {}})
    signals = asyncio.run(det.analyze(_png(), ctx))
    assert len(signals) == 1
    assert signals[0].status == SignalStatus.ERROR
    assert signals[0].details["manifest_state"] == "malformed"


def test_missing_binding_skips(monkeypatch) -> None:
    monkeypatch.delitem(sys.modules, "c2pa", raising=False)  # ensure genuinely absent
    det = C2paDetector()
    ctx = AnalysisContext(detector_config={"c2pa": {}})
    with pytest.raises(DetectorSkip) as exc:
        asyncio.run(det.analyze(_png(), ctx))
    assert exc.value.reason == "optional_dependency_missing"


def test_health_unavailable_without_binding(monkeypatch) -> None:
    monkeypatch.delitem(sys.modules, "c2pa", raising=False)
    det = C2paDetector()
    health = asyncio.run(det.health())
    assert health.status == HealthStatus.UNAVAILABLE


def test_health_healthy_with_binding(monkeypatch) -> None:
    _install_fake_c2pa(monkeypatch, json_payload=c2pa_store())
    det = C2paDetector()
    health = asyncio.run(det.health())
    assert health.status == HealthStatus.HEALTHY
