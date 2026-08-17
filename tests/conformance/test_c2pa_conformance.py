"""End-to-end C2PA conformance matrix (spec 14.2).

Each canonical C2PA state is driven through interpretation *and* the decision
policy, asserting the exact top-level decision. This is the acceptance test for
MVP criterion #2 — that absent, invalid, valid-untrusted and trusted manifests are
correctly distinguished — and #3 — that a provider is only named from a trusted
signer.
"""

from __future__ import annotations

import pytest

from genaidetect.detectors.c2pa import C2paFindings, extract_findings, interpret_findings
from genaidetect.models import Decision
from genaidetect.policy import decide
from tests.conftest import c2pa_store


def _decision_for(store: dict, verify_trust: bool = True) -> tuple[Decision, object]:
    signal, provider = interpret_findings(
        extract_findings(store), verify_trust=verify_trust
    )
    signals = [signal] if signal else []
    # One C2PA detector ran to completion for every present-or-absent manifest.
    outcome = decide(signals, completed_checks=1, applicable_detectors=1)
    if provider is not None and outcome.provider is None:
        outcome.provider = provider
    return outcome.decision, provider


CASES = {
    "absent": (
        {"active_manifest": None, "manifests": {}, "validation_status": []},
        Decision.NO_SUPPORTED_SIGNAL,
    ),
    "trusted_ai": (
        c2pa_store(validation_state="Trusted", digital_source_type="trainedAlgorithmicMedia"),
        Decision.VERIFIED_PROVIDER_GENERATED,
    ),
    "trusted_capture": (
        c2pa_store(validation_state="Trusted", digital_source_type="digitalCapture"),
        Decision.VERIFIED_PROVENANCE,
    ),
    "trusted_no_claim": (
        c2pa_store(validation_state="Trusted", digital_source_type=None),
        Decision.VERIFIED_PROVENANCE,
    ),
    "valid_untrusted": (
        c2pa_store(validation_state="Valid", digital_source_type="trainedAlgorithmicMedia"),
        Decision.INVALID_PROVENANCE,
    ),
    "tampered": (
        c2pa_store(validation_state="Invalid", codes=["assertion.dataHash.mismatch"]),
        Decision.INVALID_PROVENANCE,
    ),
    "signature_invalid": (
        c2pa_store(validation_state="Invalid", codes=["claimSignature.mismatch"]),
        Decision.INVALID_PROVENANCE,
    ),
}


@pytest.mark.parametrize("name", list(CASES))
def test_c2pa_state_maps_to_decision(name: str) -> None:
    store, expected = CASES[name]
    decision, _ = _decision_for(store)
    assert decision == expected, f"{name}: expected {expected}, got {decision}"


def test_provider_only_from_trusted_signer() -> None:
    # Trusted signer -> provider named.
    _, trusted_provider = _decision_for(c2pa_store(validation_state="Trusted"))
    assert trusted_provider is not None and trusted_provider.id == "openai"

    # Same signer but untrusted -> no provider attribution.
    _, untrusted_provider = _decision_for(c2pa_store(validation_state="Valid"))
    assert untrusted_provider is None


def test_malformed_manifest_is_invalid_provenance() -> None:
    signal, _ = interpret_findings(C2paFindings(present=True, well_formed=False))
    outcome = decide([signal], completed_checks=1, applicable_detectors=1)
    assert outcome.decision == Decision.INVALID_PROVENANCE


def test_free_form_generator_string_never_names_provider() -> None:
    # An untrusted manifest whose claim_generator *says* "OpenAI" must not yield a
    # provider attribution — trust, not strings, is the basis (spec 3.4, 19.3).
    store = c2pa_store(
        validation_state="Valid",
        issuer="Totally Legit CA",
        claim_generator="OpenAI DALL-E (spoofed)",
    )
    _, provider = _decision_for(store)
    assert provider is None
