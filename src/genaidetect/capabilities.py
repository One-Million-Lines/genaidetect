"""Capability reporting and the provider capability registry (spec 8.1, 16).

Two things live here:

* :func:`build_capabilities` — what *this deployment* has installed: detectors and
  provider adapters, their versions, whether they are configured, local/remote
  status and live health. Backs ``GET /v1/capabilities`` and ``genaidetect
  capabilities``. It never exposes secrets or watermark configurations.
* :data:`PROVIDER_REGISTRY` — a machine-readable record of the *provider landscape*
  (who watermarks/signs what, by which method, and whether a programmatic
  detection interface exists), with a ``last_verified`` date so staleness is
  visible. This mirrors the research in spec section 3 and is meant to be updated
  as providers publish new interfaces.
"""

from __future__ import annotations

import asyncio
from typing import Any

from pydantic import BaseModel, ConfigDict

from genaidetect import SCHEMA_VERSION, __version__
from genaidetect.config import Settings, load_settings
from genaidetect.detectors.base import Detector
from genaidetect.detectors.detector_registry import DetectorRegistry, default_registry
from genaidetect.models import DetectorHealth, HealthStatus
from genaidetect.policy import POLICIES
from genaidetect.providers import default_provider_registry


class ProviderCapabilityRecord(BaseModel):
    """One row of the provider capability registry (spec 16)."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    modality: str
    generation_coverage: str
    detection_method: str
    availability: str  # public | private_preview | announced | none
    api_status: str
    documentation_url: str
    last_verified: str
    adapter_id: str | None = None
    min_adapter_version: str | None = None


# Snapshot as of the spec's research cut-off (17 August 2026). Update deliberately;
# CI is expected to flag documentation changes rather than silently editing this.
PROVIDER_REGISTRY: list[ProviderCapabilityRecord] = [
    ProviderCapabilityRecord(
        provider="Anthropic (Claude)",
        modality="text",
        generation_coverage="Model-level imperceptible text watermark (models from 2026-08-02).",
        detection_method="Provider watermark; mechanism not yet publicly documented.",
        availability="announced",
        api_status="No public third-party detector yet.",
        documentation_url="https://support.claude.com/en/articles/16266773-how-claude-marks-ai-generated-content",
        last_verified="2026-08-17",
        adapter_id="anthropic_verify",
        min_adapter_version="0.0.1",
    ),
    ProviderCapabilityRecord(
        provider="Anthropic (Claude)",
        modality="file",
        generation_coverage="Signed C2PA provenance on supported generated files.",
        detection_method="C2PA manifest validation.",
        availability="public",
        api_status="Validate locally via the C2PA detector.",
        documentation_url="https://support.claude.com/en/articles/16266773-how-claude-marks-ai-generated-content",
        last_verified="2026-08-17",
        adapter_id="c2pa",
    ),
    ProviderCapabilityRecord(
        provider="Google (Gemini / SynthID)",
        modality="text",
        generation_coverage="SynthID Text token-sampling watermark in Gemini app/web.",
        detection_method="Statistical detection with matching tokenizer/config/keys.",
        availability="public",
        api_status="Open-source reference; production key not third-party detectable.",
        documentation_url="https://deepmind.google/models/synthid/",
        last_verified="2026-08-17",
        adapter_id="synthid_text",
        min_adapter_version="0.1.0",
    ),
    ProviderCapabilityRecord(
        provider="Google (image)",
        modality="image",
        generation_coverage="SynthID image watermark; C2PA in parts of the ecosystem.",
        detection_method="AI Content Detection API (pixel artifacts), private preview.",
        availability="private_preview",
        api_status="Probabilistic; excludes C2PA; not for sole critical decisions.",
        documentation_url="https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/ai-content-detection",
        last_verified="2026-08-17",
        adapter_id="google_detection",
        min_adapter_version="0.1.0",
    ),
    ProviderCapabilityRecord(
        provider="OpenAI",
        modality="image",
        generation_coverage="C2PA Content Credentials plus SynthID on supported images.",
        detection_method="OpenAI Verify API (provider-specific) and C2PA validation.",
        availability="public",
        api_status="Verify API for image/audio; text provenance not documented.",
        documentation_url="https://help.openai.com/en/articles/8912793-provenance-signals-content-credentials-synthid-in-openai-generated-content",
        last_verified="2026-08-17",
        adapter_id="openai_verify",
        min_adapter_version="0.1.0",
    ),
    ProviderCapabilityRecord(
        provider="OpenAI",
        modality="audio",
        generation_coverage="SynthID on supported generated audio.",
        detection_method="OpenAI Verify API (provider-specific).",
        availability="public",
        api_status="Verify API for image/audio.",
        documentation_url="https://openai.com/research/verify/",
        last_verified="2026-08-17",
        adapter_id="openai_verify",
        min_adapter_version="0.1.0",
    ),
    ProviderCapabilityRecord(
        provider="C2PA / Content Authenticity Initiative",
        modality="image,audio,video,document",
        generation_coverage="Cross-industry signed provenance (not an AI classifier).",
        detection_method="Manifest structure, content binding, signature and trust list.",
        availability="public",
        api_status="Validated locally via the c2pa-python binding.",
        documentation_url="https://c2pa.org/conformance/",
        last_verified="2026-08-17",
        adapter_id="c2pa",
        min_adapter_version="1.0.0",
    ),
]


class DetectorCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    display_name: str
    version: str
    evidence_class: str
    modalities: list[str]
    media_types: list[str]
    execution: str
    privacy: str
    enabled_by_default: bool
    requires_extra: str | None
    configured: bool
    health: DetectorHealth


class PolicyInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    description: str


class Capabilities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    software_version: str = __version__
    detectors: list[DetectorCapability]
    providers: list[DetectorCapability]
    provider_registry: list[ProviderCapabilityRecord]
    policies: list[PolicyInfo]
    settings: dict[str, Any]


def _configured(detector_id: str, settings: Settings) -> bool:
    if detector_id == "synthid_text":
        return bool(settings.detectors.synthid_configurations)
    # Provider adapters read their config from a detectors.<key> block if present;
    # none are enabled by default.
    return False


async def _describe(det: Detector, settings: Settings) -> DetectorCapability:
    manifest = det.manifest
    try:
        health = await det.health()
    except Exception as exc:
        health = DetectorHealth(
            detector_id=manifest.id,
            status=HealthStatus.UNAVAILABLE,
            detail=f"health check failed: {type(exc).__name__}",
            version=manifest.version,
        )
    return DetectorCapability(
        id=manifest.id,
        display_name=manifest.display_name,
        version=manifest.version,
        evidence_class=manifest.evidence_class.value,
        modalities=[m.value for m in manifest.modalities],
        media_types=manifest.media_types,
        execution=manifest.execution.value,
        privacy=manifest.privacy.value,
        enabled_by_default=manifest.enabled_by_default,
        requires_extra=manifest.requires_extra,
        configured=_configured(manifest.id, settings),
        health=health,
    )


async def build_capabilities_async(
    settings: Settings | None = None,
    *,
    detector_registry: DetectorRegistry | None = None,
    provider_registry: DetectorRegistry | None = None,
) -> Capabilities:
    settings = settings or load_settings()
    detectors = detector_registry or default_registry()
    providers = provider_registry or default_provider_registry()

    detector_caps = await asyncio.gather(
        *(_describe(d, settings) for d in detectors.all())
    )
    provider_caps = await asyncio.gather(
        *(_describe(p, settings) for p in providers.all())
    )
    return Capabilities(
        detectors=sorted(detector_caps, key=lambda c: c.id),
        providers=sorted(provider_caps, key=lambda c: c.id),
        provider_registry=PROVIDER_REGISTRY,
        policies=[PolicyInfo(id=p.id, description=p.description) for p in POLICIES.values()],
        settings=settings.public_dict(),
    )


def build_capabilities(settings: Settings | None = None) -> Capabilities:
    """Synchronous convenience wrapper around :func:`build_capabilities_async`."""
    return asyncio.run(build_capabilities_async(settings))
