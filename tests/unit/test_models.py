"""Result-schema model tests: validation, invariants and backward compatibility."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from genaidetect import SCHEMA_VERSION
from genaidetect.models import (
    AnalysisResult,
    Decision,
    DetectorManifest,
    DetectorRef,
    EvidenceClass,
    ExecutionLocation,
    InputDescriptor,
    Modality,
    Signal,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)


def _minimal_result(**overrides) -> AnalysisResult:
    data = {
        "input": InputDescriptor(
            media_type="text/plain",
            modality=Modality.TEXT,
            size_bytes=3,
            sha256="a" * 64,
        ),
        "decision": Decision.NO_SUPPORTED_SIGNAL,
        "confidence_label": "not_applicable",
    }
    data.update(overrides)
    return AnalysisResult(**data)


def test_no_human_generated_decision() -> None:
    # The whole premise: there must be no human-authorship decision anywhere.
    values = {d.value for d in Decision}
    assert "human_generated" not in values
    assert not any("human" in v for v in values)


def test_result_roundtrips_json() -> None:
    result = _minimal_result()
    payload = result.model_dump_json()
    restored = AnalysisResult.model_validate_json(payload)
    assert restored.schema_version == SCHEMA_VERSION
    assert restored.decision == Decision.NO_SUPPORTED_SIGNAL


def test_result_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        AnalysisResult.model_validate(
            {
                "input": {
                    "media_type": "text/plain",
                    "modality": "text",
                    "size_bytes": 1,
                    "sha256": "a" * 64,
                },
                "decision": "no_supported_signal",
                "confidence_label": "not_applicable",
                "totally_unexpected": True,
            }
        )


def test_signal_defaults_and_id_prefix() -> None:
    signal = Signal(
        evidence_class=EvidenceClass.STRUCTURAL_MARKER,
        supports=SignalSupports.NONE,
        detector=DetectorRef(id="x", version="1"),
        status=SignalStatus.DETECTED,
        strength=SignalStrength.INFORMATIONAL,
    )
    assert signal.id.startswith("sig_")
    assert signal.score is None
    assert signal.limitations == []


def test_analysis_id_and_timestamp_present() -> None:
    result = _minimal_result()
    assert result.analysis_id.startswith("an_")
    assert result.created_at.tzinfo is not None


def test_forward_compatible_additive_field_read() -> None:
    # Simulate a client reading a payload that gained an *additional* top-level
    # detail it doesn't model: consumers should be able to ignore extras. We model
    # this by ensuring signal.details is an open dict.
    signal = Signal(
        evidence_class=EvidenceClass.SIGNED_PROVENANCE,
        supports=SignalSupports.SYNTHETIC_GENERATION,
        detector=DetectorRef(id="c2pa", version="1"),
        status=SignalStatus.DETECTED,
        strength=SignalStrength.VERIFIED,
        details={"future_field": {"nested": 1}},
    )
    parsed = json.loads(signal.model_dump_json())
    assert parsed["details"]["future_field"]["nested"] == 1


def test_detector_manifest_media_type_support() -> None:
    manifest = DetectorManifest(
        id="img",
        version="1",
        display_name="img",
        description="",
        evidence_class=EvidenceClass.FORENSIC_CLASSIFIER,
        modalities=[Modality.IMAGE],
        execution=ExecutionLocation.LOCAL,
    )
    assert manifest.supports_media_type("image/png")
    assert not manifest.supports_media_type("text/plain")


def test_detector_manifest_explicit_allowlist() -> None:
    manifest = DetectorManifest(
        id="png-only",
        version="1",
        display_name="png",
        description="",
        evidence_class=EvidenceClass.FORENSIC_CLASSIFIER,
        modalities=[Modality.IMAGE],
        media_types=["image/png"],
        execution=ExecutionLocation.LOCAL,
    )
    assert manifest.supports_media_type("image/png")
    assert not manifest.supports_media_type("image/jpeg")
