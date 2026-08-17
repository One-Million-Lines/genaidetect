"""Decision policy (spec 4.2, 4.3, 4.4, 7.4).

``decide()`` is a **pure, unit-testable function**: given a list of signals and a
small summary of which checks ran, it returns a decision, confidence label,
ordered signals, an optional provider attribution and the limitations to attach.

Core rules:

* Evidence precedence — stronger evidence always wins; a weaker signal must never
  silently override a stronger one (spec 4.3).
* Conflicts are surfaced, not hidden — a trusted capture-origin credential that
  disagrees with a strong synthetic signal yields ``conflicting_signals`` and both
  signals are preserved (spec 4.3).
* Scores are never fused into one universal probability (spec 4.4).
* There is no ``human_generated`` outcome, ever.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from genaidetect.models import (
    ConfidenceLabel,
    Decision,
    EvidenceClass,
    ProviderRef,
    Signal,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)

# Baseline limitation attached to every result (spec section 6 example).
_UNIVERSAL_LIMITATION = (
    "This result does not establish factual accuracy, ownership, intent, or "
    "authorship identity."
)

_NEVER_HUMAN_LIMITATION = (
    "Absence of a supported signal is not evidence of human authorship."
)


@dataclass(frozen=True)
class Policy:
    """A named decision policy."""

    id: str
    description: str
    #: When False, forensic classifiers cannot by themselves reach likely_synthetic.
    allow_classifier_only_decision: bool = True


POLICIES: dict[str, Policy] = {
    "default": Policy(
        id="default",
        description=(
            "Balanced policy: honors evidence precedence and lets calibrated "
            "forensic classifiers reach 'likely_synthetic' as a secondary signal."
        ),
    ),
    "strict": Policy(
        id="strict",
        description=(
            "Conservative policy for high-stakes use: only cryptographic provenance "
            "or a positively detected watermark/attestation drives a positive "
            "decision; forensic classifiers are reported but never decisive."
        ),
        allow_classifier_only_decision=False,
    ),
}


@dataclass
class PolicyOutcome:
    decision: Decision
    confidence_label: ConfidenceLabel
    ordered_signals: list[Signal]
    provider: ProviderRef | None = None
    limitations: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Signal classification helpers
# --------------------------------------------------------------------------- #

_PROVENANCE_INVALID_STATES = {
    "malformed",
    "content_binding_invalid",
    "signature_invalid",
    "valid_untrusted",
}


def _is(signal: Signal, evidence: EvidenceClass) -> bool:
    return signal.evidence_class == evidence


def _provenance_category(signal: Signal) -> str:
    """Categorize a signed_provenance signal for the decision tree."""
    if signal.supports == SignalSupports.TAMPERING:
        return "tampered"
    if signal.status == SignalStatus.ERROR:
        return "invalid"
    state = str(signal.details.get("manifest_state", ""))
    if state in _PROVENANCE_INVALID_STATES:
        return "invalid"
    if signal.strength == SignalStrength.VERIFIED:
        if signal.supports == SignalSupports.SYNTHETIC_GENERATION:
            return "verified_synthetic"
        if signal.supports == SignalSupports.AUTHENTIC_PROVENANCE:
            return "verified_authentic"
    return "other"


def _detected_synthetic(signal: Signal, evidence: EvidenceClass) -> bool:
    return (
        _is(signal, evidence)
        and signal.status == SignalStatus.DETECTED
        and signal.supports == SignalSupports.SYNTHETIC_GENERATION
    )


def _precedence_rank(signal: Signal) -> int:
    """Lower rank == stronger evidence (spec 4.3), for deterministic ordering."""
    order = {
        EvidenceClass.SIGNED_PROVENANCE: 0,
        EvidenceClass.PROVIDER_ATTESTATION: 1,
        EvidenceClass.EMBEDDED_WATERMARK: 2,
        EvidenceClass.FORENSIC_CLASSIFIER: 3,
        EvidenceClass.STRUCTURAL_MARKER: 4,
    }
    return order.get(signal.evidence_class, 5)


def _order_signals(signals: list[Signal]) -> list[Signal]:
    return sorted(signals, key=lambda s: (_precedence_rank(s), s.detector.id, s.id))


def _provider_from_signal(signal: Signal) -> ProviderRef | None:
    payload = signal.details.get("_provider")
    if isinstance(payload, dict):
        return ProviderRef.model_validate(payload)
    return None


# --------------------------------------------------------------------------- #
# The decision function
# --------------------------------------------------------------------------- #


def decide(
    signals: list[Signal],
    *,
    completed_checks: int = 0,
    applicable_detectors: int = 0,
    policy_id: str = "default",
) -> PolicyOutcome:
    """Apply the decision policy to ``signals`` and return a :class:`PolicyOutcome`."""
    policy = POLICIES.get(policy_id, POLICIES["default"])
    ordered = _order_signals(signals)
    limitations = [_UNIVERSAL_LIMITATION]

    provenance = [s for s in signals if _is(s, EvidenceClass.SIGNED_PROVENANCE)]
    prov_cats = {_provenance_category(s) for s in provenance}

    verified_synthetic = [
        s for s in provenance if _provenance_category(s) == "verified_synthetic"
    ]
    verified_authentic = [
        s for s in provenance if _provenance_category(s) == "verified_authentic"
    ]

    watermark = [
        s
        for s in signals
        if _detected_synthetic(s, EvidenceClass.EMBEDDED_WATERMARK)
        or _detected_synthetic(s, EvidenceClass.PROVIDER_ATTESTATION)
    ]
    strong_classifier = [
        s
        for s in signals
        if _detected_synthetic(s, EvidenceClass.FORENSIC_CLASSIFIER)
    ]

    def finish(
        decision: Decision,
        confidence: ConfidenceLabel,
        provider: ProviderRef | None = None,
        extra: list[str] | None = None,
    ) -> PolicyOutcome:
        limits = list(limitations)
        if extra:
            limits.extend(extra)
        if decision in {
            Decision.NO_SUPPORTED_SIGNAL,
            Decision.INCONCLUSIVE,
            Decision.VERIFIED_PROVENANCE,
        }:
            limits.append(_NEVER_HUMAN_LIMITATION)
        return PolicyOutcome(
            decision=decision,
            confidence_label=confidence,
            ordered_signals=ordered,
            provider=provider,
            limitations=limits,
        )

    # 1. Strongest: trusted, content-bound provenance that asserts AI generation.
    if verified_synthetic:
        # A trusted synthetic credential is authoritative; agreeing watermarks or
        # classifiers reinforce rather than conflict with it.
        provider = _provider_from_signal(verified_synthetic[0])
        return finish(Decision.VERIFIED_PROVIDER_GENERATED, ConfidenceLabel.HIGH, provider)

    # 2. A positively detected watermark or provider attestation.
    if watermark:
        # Conflict: trusted capture-origin provenance vs a strong synthetic mark.
        if verified_authentic:
            return finish(
                Decision.CONFLICTING_SIGNALS,
                ConfidenceLabel.NOT_APPLICABLE,
                extra=[
                    "A trusted capture-origin credential conflicts with a detected "
                    "synthetic watermark; both signals are preserved for review."
                ],
            )
        provider = next(
            (p for s in watermark if (p := _provider_from_signal(s)) is not None),
            None,
        )
        confidence = (
            ConfidenceLabel.HIGH
            if any(_is(s, EvidenceClass.PROVIDER_ATTESTATION) for s in watermark)
            or any(s.strength == SignalStrength.STRONG for s in watermark)
            else ConfidenceLabel.MEDIUM
        )
        return finish(Decision.WATERMARK_DETECTED, confidence, provider)

    # 3. Trusted provenance that does not assert AI generation.
    if verified_authentic:
        if strong_classifier and policy.allow_classifier_only_decision:
            return finish(
                Decision.CONFLICTING_SIGNALS,
                ConfidenceLabel.NOT_APPLICABLE,
                extra=[
                    "Trusted capture-origin provenance conflicts with a forensic "
                    "classifier indicating synthetic content."
                ],
            )
        # A trusted signer may still be named (attribution_basis=trusted_c2pa_signer).
        provider = _provider_from_signal(verified_authentic[0])
        return finish(Decision.VERIFIED_PROVENANCE, ConfidenceLabel.HIGH, provider)

    # 4. Forensic classifier(s) crossing threshold — a secondary signal only.
    if strong_classifier and policy.allow_classifier_only_decision:
        calibrated = any(
            s.calibration and s.calibration.version not in (None, "uncalibrated")
            for s in strong_classifier
        )
        confidence = ConfidenceLabel.MEDIUM if calibrated else ConfidenceLabel.LOW
        return finish(
            Decision.LIKELY_SYNTHETIC,
            confidence,
            extra=[
                "This is a probabilistic classifier result, not verified provenance "
                "or a watermark; interpret it with the stated calibration limits."
            ],
        )

    # 5. Provenance exists but is invalid / untrusted / tampered.
    if prov_cats & {"invalid", "tampered", "other"}:
        return finish(Decision.INVALID_PROVENANCE, ConfidenceLabel.NOT_APPLICABLE)

    # 6/7. Nothing positive. Distinguish "checked, found nothing" from "couldn't check".
    if applicable_detectors == 0 or completed_checks == 0:
        return finish(Decision.INCONCLUSIVE, ConfidenceLabel.NOT_APPLICABLE)
    return finish(Decision.NO_SUPPORTED_SIGNAL, ConfidenceLabel.NOT_APPLICABLE)
