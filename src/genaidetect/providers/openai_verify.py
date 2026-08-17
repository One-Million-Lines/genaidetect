"""OpenAI provenance verification adapter (spec 3.3, 5.5).

OpenAI documents provenance signals for supported **images** (C2PA + SynthID) and
**audio** (SynthID); **text is not** a currently documented provenance interface,
so this adapter never claims to detect OpenAI text. It is a disabled-by-default
remote adapter: it is implemented as a capability descriptor and gated stub until
stable OpenAI Verify API access and endpoint documentation are wired.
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


class OpenAIVerifyAdapter(ProviderAdapter):
    config_key = "openai_verify"

    manifest = DetectorManifest(
        id="openai_verify",
        version="0.1.0",
        display_name="OpenAI Verify (image/audio)",
        description=(
            "Checks supported image/audio assets for OpenAI provenance signals via "
            "the OpenAI Verify API. Provider-specific; does not detect arbitrary "
            "third-party AI content and never inspects text."
        ),
        evidence_class=EvidenceClass.PROVIDER_ATTESTATION,
        modalities=[Modality.IMAGE, Modality.AUDIO],
        execution=ExecutionLocation.REMOTE,
        privacy=PrivacyPosture.CONTENT_LEAVES_DEPLOYMENT,
        enabled_by_default=False,
        requires_extra="providers",
    )
