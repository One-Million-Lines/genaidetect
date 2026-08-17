"""C2PA interpretation unit tests (binding-free, from synthetic manifest JSON)."""

from __future__ import annotations

from genaidetect.detectors.c2pa import extract_findings, interpret_findings
from genaidetect.models import (
    AttributionBasis,
    EvidenceClass,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)
from tests.conftest import c2pa_store


def _interpret(store: dict, verify_trust: bool = True):
    return interpret_findings(
        extract_findings(store), verify_trust=verify_trust, include_details=True
    )


def test_absent_manifest_yields_no_signal() -> None:
    signal, provider = interpret_findings(extract_findings({"manifests": {}}))
    assert signal is None and provider is None


def test_trusted_ai_generated() -> None:
    signal, provider = _interpret(c2pa_store(validation_state="Trusted"))
    assert signal.evidence_class == EvidenceClass.SIGNED_PROVENANCE
    assert signal.supports == SignalSupports.SYNTHETIC_GENERATION
    assert signal.strength == SignalStrength.VERIFIED
    assert signal.details["manifest_state"] == "trusted"
    assert provider is not None
    assert provider.id == "openai"
    assert provider.attribution_basis == AttributionBasis.TRUSTED_C2PA_SIGNER


def test_trusted_capture_origin_no_ai_claim() -> None:
    store = c2pa_store(
        validation_state="Trusted",
        digital_source_type="digitalCapture",
        issuer="Leica Camera AG",
    )
    signal, provider = _interpret(store)
    assert signal.supports == SignalSupports.AUTHENTIC_PROVENANCE
    assert signal.strength == SignalStrength.VERIFIED
    # A camera-origin credential should map to a provider name too.
    assert provider is not None and provider.id == "leica"


def test_valid_but_untrusted_has_no_provider() -> None:
    signal, provider = _interpret(c2pa_store(validation_state="Valid"))
    assert signal.details["manifest_state"] == "valid_untrusted"
    assert signal.strength == SignalStrength.STRONG
    # Provider identity is never asserted from an untrusted signer.
    assert provider is None


def test_valid_untrusted_ignored_when_trust_disabled() -> None:
    # With trust verification disabled, "Valid" is treated as the operator's bar.
    signal, provider = _interpret(c2pa_store(validation_state="Valid"), verify_trust=False)
    assert signal.details["manifest_state"] == "trusted"
    assert signal.supports == SignalSupports.SYNTHETIC_GENERATION
    # But we still won't invent a provider from an unverified signer.
    assert provider is None


def test_tampered_content_binding() -> None:
    store = c2pa_store(
        validation_state="Invalid", codes=["assertion.dataHash.mismatch"]
    )
    signal, provider = _interpret(store)
    assert signal.supports == SignalSupports.TAMPERING
    assert signal.details["manifest_state"] == "content_binding_invalid"
    assert signal.status == SignalStatus.DETECTED
    assert provider is None


def test_signature_invalid() -> None:
    store = c2pa_store(
        validation_state="Invalid", codes=["claimSignature.mismatch"]
    )
    signal, _ = _interpret(store)
    assert signal.details["manifest_state"] == "signature_invalid"
    assert signal.strength == SignalStrength.WEAK


def test_malformed_manifest_from_findings() -> None:
    from genaidetect.detectors.c2pa import C2paFindings

    signal, provider = interpret_findings(
        C2paFindings(present=True, well_formed=False), verify_trust=True
    )
    assert signal.status == SignalStatus.ERROR
    assert signal.details["manifest_state"] == "malformed"
    assert provider is None


def test_ingredient_chain_counted() -> None:
    store = c2pa_store(validation_state="Trusted", ingredients=3)
    signal, _ = _interpret(store)
    assert signal.details["ingredient_count"] == 3


def test_extracted_strings_are_sanitized() -> None:
    # A claim generator containing control characters must be cleaned.
    store = c2pa_store(validation_state="Trusted", claim_generator="Evil\u202eGen\x00")
    findings = extract_findings(store)
    assert "\x00" not in (findings.claim_generator or "")
    assert "\u202e" not in (findings.claim_generator or "")


def test_composite_ai_source_type() -> None:
    store = c2pa_store(
        validation_state="Trusted",
        digital_source_type="compositeWithTrainedAlgorithmicMedia",
    )
    signal, _ = _interpret(store)
    assert signal.supports == SignalSupports.SYNTHETIC_GENERATION
