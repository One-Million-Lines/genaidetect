"""Anthropic Claude verification adapter (spec 3.1, 5.5).

Anthropic states that supported Claude models apply an imperceptible text
watermark and may add signed C2PA provenance to generated files, and has promised
third-party detection support — but the technical detection mechanism is not yet
publicly documented. Accordingly this adapter is a **capability placeholder**: it
declares intent and coverage but never claims Claude-text detection until Anthropic
publishes a supported detector or specification.

A mark, when detection becomes available, means content may have been *processed*
by Claude — not that Claude authored it.
"""

from __future__ import annotations

from genaidetect.models import (
    DetectorManifest,
    EvidenceClass,
    ExecutionLocation,
    Modality,
    PrivacyPosture,
)
from genaidetect.providers.base import ProviderAdapter


class AnthropicVerifyAdapter(ProviderAdapter):
    config_key = "anthropic_verify"

    manifest = DetectorManifest(
        id="anthropic_verify",
        version="0.0.1",
        display_name="Anthropic Claude verification",
        description=(
            "Capability placeholder for Claude text/file verification. Disabled and "
            "non-functional until Anthropic publishes supported detection docs; a "
            "mark would indicate processing by Claude, not authorship."
        ),
        evidence_class=EvidenceClass.PROVIDER_ATTESTATION,
        modalities=[Modality.TEXT, Modality.IMAGE, Modality.DOCUMENT],
        execution=ExecutionLocation.REMOTE,
        privacy=PrivacyPosture.CONTENT_LEAVES_DEPLOYMENT,
        enabled_by_default=False,
        requires_extra="providers",
    )
