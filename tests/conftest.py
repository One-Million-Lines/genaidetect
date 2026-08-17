"""Shared test fixtures and helpers."""

from __future__ import annotations

from typing import Any

import pytest

from genaidetect.detectors.base import BaseDetector, DetectorSkip
from genaidetect.models import (
    AnalysisContext,
    ContentInput,
    DetectorManifest,
    EvidenceClass,
    ExecutionLocation,
    Modality,
    Signal,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)


class FakeDetector(BaseDetector):
    """A configurable detector for orchestrator/policy tests."""

    def __init__(
        self,
        detector_id: str,
        *,
        signals: list[Signal] | None = None,
        skip: DetectorSkip | None = None,
        error: Exception | None = None,
        sleep: float = 0.0,
        modalities: list[Modality] | None = None,
        evidence_class: EvidenceClass = EvidenceClass.FORENSIC_CLASSIFIER,
        execution: ExecutionLocation = ExecutionLocation.LOCAL,
        enabled_by_default: bool = True,
    ) -> None:
        self._signals = signals or []
        self._skip = skip
        self._error = error
        self._sleep = sleep
        self.manifest = DetectorManifest(
            id=detector_id,
            version="9.9.9",
            display_name=detector_id,
            description="fake",
            evidence_class=evidence_class,
            modalities=modalities or [Modality.TEXT, Modality.IMAGE],
            execution=execution,
            enabled_by_default=enabled_by_default,
        )

    async def analyze(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]:
        if self._sleep:
            import asyncio

            await asyncio.sleep(self._sleep)
        if self._skip is not None:
            raise self._skip
        if self._error is not None:
            raise self._error
        return list(self._signals)


def make_signal(
    *,
    evidence_class: EvidenceClass,
    supports: SignalSupports,
    status: SignalStatus = SignalStatus.DETECTED,
    strength: SignalStrength = SignalStrength.STRONG,
    detector_id: str = "fake",
    **details: Any,
) -> Signal:
    from genaidetect.models import DetectorRef

    return Signal(
        evidence_class=evidence_class,
        supports=supports,
        detector=DetectorRef(id=detector_id, version="9.9.9"),
        status=status,
        strength=strength,
        details=details,
    )


def c2pa_store(
    *,
    validation_state: str = "Trusted",
    digital_source_type: str | None = "trainedAlgorithmicMedia",
    issuer: str = "OpenAI, Inc.",
    codes: list[str] | None = None,
    claim_generator: str = "OpenAI DALL-E 3",
    ingredients: int = 0,
) -> dict[str, Any]:
    """Build a synthetic c2pa-python manifest-store JSON dict for tests."""
    actions: list[dict[str, Any]] = [{"action": "c2pa.created"}]
    if digital_source_type is not None:
        base = "http://cv.iptc.org/newscodes/digitalsourcetype/"
        actions[0]["digitalSourceType"] = base + digital_source_type
    manifest = {
        "claim_generator": claim_generator,
        "signature_info": {"issuer": issuer, "time": "2026-08-17T00:00:00Z"},
        "assertions": [{"label": "c2pa.actions", "data": {"actions": actions}}],
        "ingredients": [{"title": f"ingredient-{i}"} for i in range(ingredients)],
    }
    return {
        "active_manifest": "urn:uuid:1",
        "manifests": {"urn:uuid:1": manifest},
        "validation_state": validation_state,
        "validation_status": [{"code": c} for c in (codes or [])],
    }


@pytest.fixture
def text_context() -> AnalysisContext:
    return AnalysisContext(policy_id="default", include_details=True)
