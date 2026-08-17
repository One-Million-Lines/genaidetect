"""Google AI Content Detection API adapter (spec 3.2, 5.5).

Google's AI Content Detection API is a probabilistic **image** detector (private
preview) based on pixel artifacts; it explicitly excludes C2PA verification and
must not be the sole basis for sanctions or critical decisions. This adapter is a
disabled-by-default remote capability descriptor until preview access is wired.

This adapter is distinct from Google SynthID *media* verification, for which no
supported programmatic third-party interface is assumed here.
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


class GoogleDetectionAdapter(ProviderAdapter):
    config_key = "google_detection"

    manifest = DetectorManifest(
        id="google_detection",
        version="0.1.0",
        display_name="Google AI Content Detection (image)",
        description=(
            "Probabilistic image detector (private preview) based on pixel "
            "artifacts. Excludes C2PA; must not be the sole basis for critical "
            "decisions."
        ),
        evidence_class=EvidenceClass.PROVIDER_ATTESTATION,
        modalities=[Modality.IMAGE],
        execution=ExecutionLocation.REMOTE,
        privacy=PrivacyPosture.CONTENT_LEAVES_DEPLOYMENT,
        enabled_by_default=False,
        requires_extra="providers",
    )
