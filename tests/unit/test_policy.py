"""Decision-policy tests: precedence, conflicts, and every decision path."""

from __future__ import annotations

from genaidetect.models import (
    ConfidenceLabel,
    Decision,
    EvidenceClass,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)
from genaidetect.policy import decide
from tests.conftest import make_signal


def _verified_provenance_ai() -> object:
    return make_signal(
        evidence_class=EvidenceClass.SIGNED_PROVENANCE,
        supports=SignalSupports.SYNTHETIC_GENERATION,
        strength=SignalStrength.VERIFIED,
        detector_id="c2pa",
        manifest_state="trusted",
    )


def test_no_signals_with_completed_check_is_no_supported_signal() -> None:
    outcome = decide([], completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.NO_SUPPORTED_SIGNAL
    assert outcome.confidence_label == ConfidenceLabel.NOT_APPLICABLE


def test_no_checks_is_inconclusive() -> None:
    outcome = decide([], completed_checks=0, applicable_detectors=0)
    assert outcome.decision == Decision.INCONCLUSIVE


def test_never_asserts_human_authorship_limitation() -> None:
    outcome = decide([], completed_checks=1, applicable_detectors=1)
    assert any("not evidence of human authorship" in lim for lim in outcome.limitations)


def test_verified_provider_generated_wins() -> None:
    signals = [_verified_provenance_ai()]
    outcome = decide(signals, completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.VERIFIED_PROVIDER_GENERATED
    assert outcome.confidence_label == ConfidenceLabel.HIGH


def test_verified_provenance_without_ai_claim() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.SIGNED_PROVENANCE,
            supports=SignalSupports.AUTHENTIC_PROVENANCE,
            strength=SignalStrength.VERIFIED,
            detector_id="c2pa",
            manifest_state="trusted",
        )
    ]
    outcome = decide(signals, completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.VERIFIED_PROVENANCE


def test_verified_provenance_promotes_trusted_signer() -> None:
    from genaidetect.models import AttributionBasis, ProviderRef

    provider = ProviderRef(
        id="leica", display_name="Leica", attribution_basis=AttributionBasis.TRUSTED_C2PA_SIGNER
    )
    signal = make_signal(
        evidence_class=EvidenceClass.SIGNED_PROVENANCE,
        supports=SignalSupports.AUTHENTIC_PROVENANCE,
        strength=SignalStrength.VERIFIED,
        detector_id="c2pa",
        manifest_state="trusted",
        _provider=provider.model_dump(),
    )
    outcome = decide([signal], completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.VERIFIED_PROVENANCE
    assert outcome.provider is not None
    assert outcome.provider.id == "leica"


def test_watermark_detected() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.EMBEDDED_WATERMARK,
            supports=SignalSupports.SYNTHETIC_GENERATION,
            strength=SignalStrength.STRONG,
            detector_id="synthid_text",
        )
    ]
    outcome = decide(signals, completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.WATERMARK_DETECTED


def test_provenance_precedence_over_watermark() -> None:
    # A trusted provenance claim outranks a watermark; both are preserved.
    signals = [
        make_signal(
            evidence_class=EvidenceClass.EMBEDDED_WATERMARK,
            supports=SignalSupports.SYNTHETIC_GENERATION,
            strength=SignalStrength.STRONG,
            detector_id="synthid_text",
        ),
        _verified_provenance_ai(),
    ]
    outcome = decide(signals, completed_checks=2, applicable_detectors=2)
    assert outcome.decision == Decision.VERIFIED_PROVIDER_GENERATED
    assert len(outcome.ordered_signals) == 2
    # Signed provenance is ordered first (strongest evidence).
    assert outcome.ordered_signals[0].evidence_class == EvidenceClass.SIGNED_PROVENANCE


def test_conflict_capture_provenance_vs_watermark() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.SIGNED_PROVENANCE,
            supports=SignalSupports.AUTHENTIC_PROVENANCE,
            strength=SignalStrength.VERIFIED,
            detector_id="c2pa",
            manifest_state="trusted",
        ),
        make_signal(
            evidence_class=EvidenceClass.EMBEDDED_WATERMARK,
            supports=SignalSupports.SYNTHETIC_GENERATION,
            strength=SignalStrength.STRONG,
            detector_id="synthid_text",
        ),
    ]
    outcome = decide(signals, completed_checks=2, applicable_detectors=2)
    assert outcome.decision == Decision.CONFLICTING_SIGNALS
    # Both signals preserved.
    assert len(outcome.ordered_signals) == 2


def test_conflict_capture_provenance_vs_classifier() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.SIGNED_PROVENANCE,
            supports=SignalSupports.AUTHENTIC_PROVENANCE,
            strength=SignalStrength.VERIFIED,
            detector_id="c2pa",
            manifest_state="trusted",
        ),
        make_signal(
            evidence_class=EvidenceClass.FORENSIC_CLASSIFIER,
            supports=SignalSupports.SYNTHETIC_GENERATION,
            strength=SignalStrength.MODERATE,
            detector_id="img-clf",
        ),
    ]
    outcome = decide(signals, completed_checks=2, applicable_detectors=2)
    assert outcome.decision == Decision.CONFLICTING_SIGNALS


def test_likely_synthetic_from_classifier() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.FORENSIC_CLASSIFIER,
            supports=SignalSupports.SYNTHETIC_GENERATION,
            strength=SignalStrength.MODERATE,
            detector_id="img-clf",
        )
    ]
    outcome = decide(signals, completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.LIKELY_SYNTHETIC
    # Uncalibrated classifier => low confidence.
    assert outcome.confidence_label == ConfidenceLabel.LOW


def test_strict_policy_ignores_classifier() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.FORENSIC_CLASSIFIER,
            supports=SignalSupports.SYNTHETIC_GENERATION,
            strength=SignalStrength.MODERATE,
            detector_id="img-clf",
        )
    ]
    outcome = decide(signals, completed_checks=1, applicable_detectors=1, policy_id="strict")
    # Under strict policy a classifier alone is never decisive.
    assert outcome.decision == Decision.NO_SUPPORTED_SIGNAL


def test_invalid_provenance_from_tampering() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.SIGNED_PROVENANCE,
            supports=SignalSupports.TAMPERING,
            strength=SignalStrength.STRONG,
            detector_id="c2pa",
            manifest_state="content_binding_invalid",
        )
    ]
    outcome = decide(signals, completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.INVALID_PROVENANCE


def test_structural_marker_alone_is_no_supported_signal() -> None:
    signals = [
        make_signal(
            evidence_class=EvidenceClass.STRUCTURAL_MARKER,
            supports=SignalSupports.NONE,
            status=SignalStatus.DETECTED,
            strength=SignalStrength.WEAK,
            detector_id="structural_text",
        )
    ]
    outcome = decide(signals, completed_checks=1, applicable_detectors=1)
    # Informational markers never drive a positive decision.
    assert outcome.decision == Decision.NO_SUPPORTED_SIGNAL


def test_deterministic_signal_ordering() -> None:
    # Build signals out of precedence order; expect stable precedence sort.
    signals = [
        make_signal(
            evidence_class=EvidenceClass.STRUCTURAL_MARKER,
            supports=SignalSupports.NONE,
            detector_id="structural_text",
        ),
        make_signal(
            evidence_class=EvidenceClass.FORENSIC_CLASSIFIER,
            supports=SignalSupports.SYNTHETIC_GENERATION,
            detector_id="img-clf",
        ),
        _verified_provenance_ai(),
    ]
    outcome = decide(signals, completed_checks=3, applicable_detectors=3)
    classes = [s.evidence_class for s in outcome.ordered_signals]
    assert classes == [
        EvidenceClass.SIGNED_PROVENANCE,
        EvidenceClass.FORENSIC_CLASSIFIER,
        EvidenceClass.STRUCTURAL_MARKER,
    ]
