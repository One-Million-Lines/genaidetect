"""Canonical data model for genaidetect.

This module defines the language-neutral **result schema** (spec section 6) as
Pydantic v2 models, plus the runtime types passed to detectors (spec 7.3). The
serialized result schema is versioned by :data:`genaidetect.SCHEMA_VERSION` and is
intended to stay backward compatible: fields are added, not repurposed, and
unknown enum values must be tolerated by generated clients.

Design rules encoded here:

* There is **no** ``human_generated`` decision (spec 4.2).
* Unrelated scores are never fused into one universal "AI probability"; every
  :class:`Signal` carries its own score, threshold and calibration (spec 4.4).
* A provider identity is only ever asserted from a trusted basis, never a
  free-form metadata string (spec 19.3).
"""

from __future__ import annotations

import secrets
import time
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from genaidetect import SCHEMA_VERSION
from genaidetect.mime import Modality as Modality
from genaidetect.mime import modality_for

# --------------------------------------------------------------------------- #
# Identifier helpers
# --------------------------------------------------------------------------- #

_B32 = "0123456789abcdefghjkmnpqrstvwxyz"  # Crockford-ish, lowercase, no vowels.


def _short_id(prefix: str) -> str:
    """Return a short, roughly time-sortable, dependency-free identifier."""
    millis = int(time.time() * 1000)
    time_part = ""
    for _ in range(8):
        time_part = _B32[millis & 0x1F] + time_part
        millis >>= 5
    rand_part = "".join(secrets.choice(_B32) for _ in range(8))
    return f"{prefix}_{time_part}{rand_part}"


def new_analysis_id() -> str:
    return _short_id("an")


def new_signal_id() -> str:
    return _short_id("sig")


# --------------------------------------------------------------------------- #
# Enumerations (spec section 4)
# --------------------------------------------------------------------------- #


class EvidenceClass(StrEnum):
    """The category of evidence a signal represents (spec 4.1)."""

    SIGNED_PROVENANCE = "signed_provenance"
    EMBEDDED_WATERMARK = "embedded_watermark"
    PROVIDER_ATTESTATION = "provider_attestation"
    FORENSIC_CLASSIFIER = "forensic_classifier"
    STRUCTURAL_MARKER = "structural_marker"


class Decision(StrEnum):
    """Top-level decision vocabulary (spec 4.2). Note: no ``human_generated``."""

    VERIFIED_PROVIDER_GENERATED = "verified_provider_generated"
    WATERMARK_DETECTED = "watermark_detected"
    LIKELY_SYNTHETIC = "likely_synthetic"
    VERIFIED_PROVENANCE = "verified_provenance"
    INVALID_PROVENANCE = "invalid_provenance"
    CONFLICTING_SIGNALS = "conflicting_signals"
    NO_SUPPORTED_SIGNAL = "no_supported_signal"
    INCONCLUSIVE = "inconclusive"


class ConfidenceLabel(StrEnum):
    """Policy-derived label. Deliberately not a fabricated percentage (spec 4.4)."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NOT_APPLICABLE = "not_applicable"


class SignalSupports(StrEnum):
    """What conclusion a signal, if trusted, would support."""

    SYNTHETIC_GENERATION = "synthetic_generation"
    AI_PROCESSING = "ai_processing"
    AUTHENTIC_PROVENANCE = "authentic_provenance"
    TAMPERING = "tampering"
    NONE = "none"


class SignalStatus(StrEnum):
    DETECTED = "detected"
    NOT_DETECTED = "not_detected"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class SignalStrength(StrEnum):
    """How much weight a signal carries. ``verified`` is cryptographic proof."""

    VERIFIED = "verified"
    STRONG = "strong"
    MODERATE = "moderate"
    WEAK = "weak"
    INFORMATIONAL = "informational"


class CheckStatus(StrEnum):
    COMPLETED = "completed"
    SKIPPED = "skipped"
    ERROR = "error"
    TIMEOUT = "timeout"
    NOT_APPLICABLE = "not_applicable"


class ExecutionLocation(StrEnum):
    LOCAL = "local"
    REMOTE = "remote"


class PrivacyPosture(StrEnum):
    """Where content goes when a detector runs (spec 5.5, 12.1)."""

    ON_DEVICE = "on_device"
    HASH_ONLY = "hash_only"
    CONTENT_LEAVES_DEPLOYMENT = "content_leaves_deployment"


class AttributionBasis(StrEnum):
    """The only permitted grounds for naming a provider (spec 19.3)."""

    TRUSTED_C2PA_SIGNER = "trusted_c2pa_signer"
    PROVIDER_WATERMARK = "provider_watermark"
    PROVIDER_ATTESTATION = "provider_attestation"


# --------------------------------------------------------------------------- #
# Serialized result components (spec section 6)
# --------------------------------------------------------------------------- #


class DetectorRef(BaseModel):
    """Identity and versions of the detector that produced a signal/check."""

    model_config = ConfigDict(extra="forbid")

    id: str
    version: str
    ruleset_version: str | None = None
    model_version: str | None = None


class CalibrationRef(BaseModel):
    """Per-signal calibration metadata (spec 4.4). Never fabricated."""

    model_config = ConfigDict(extra="forbid")

    version: str | None = None
    population: str | None = None
    fpr_target: float | None = None
    operating_point: str | None = None


class Signal(BaseModel):
    """A single, self-describing piece of evidence."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=new_signal_id)
    evidence_class: EvidenceClass
    supports: SignalSupports
    detector: DetectorRef
    status: SignalStatus
    strength: SignalStrength
    score: float | None = None
    normalized_confidence: float | None = None
    threshold: float | None = None
    calibration: CalibrationRef | None = None
    min_input: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


class Check(BaseModel):
    """Record of a detector that ran, was skipped, timed out or errored.

    Detector failures live here — they are not automatically HTTP errors
    (spec 6.2). Every detector selected for an input yields exactly one check.
    """

    model_config = ConfigDict(extra="forbid")

    detector_id: str
    status: CheckStatus
    reason: str | None = None
    detail: str | None = None
    timing_ms: int | None = None


class TextStatistics(BaseModel):
    """Descriptive statistics for text inputs (spec 6.1)."""

    model_config = ConfigDict(extra="forbid")

    codepoint_count: int
    byte_length: int
    whitespace_normalized_length: int
    language: str | None = None
    token_counts: dict[str, int] = Field(default_factory=dict)
    too_short_for: list[str] = Field(default_factory=list)
    normalization_performed: bool = False


class InputDescriptor(BaseModel):
    """Non-sensitive description of the analyzed input."""

    model_config = ConfigDict(extra="forbid")

    media_type: str
    media_type_basis: str = "bytes"
    modality: Modality
    size_bytes: int
    sha256: str
    text_statistics: TextStatistics | None = None


class ProviderRef(BaseModel):
    """A named provider plus the trusted basis for the attribution."""

    model_config = ConfigDict(extra="forbid")

    id: str
    display_name: str
    attribution_basis: AttributionBasis


class AnalysisResult(BaseModel):
    """The canonical, serializable analysis result (spec section 6)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    analysis_id: str = Field(default_factory=new_analysis_id)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    input: InputDescriptor
    decision: Decision
    confidence_label: ConfidenceLabel
    provider: ProviderRef | None = None
    signals: list[Signal] = Field(default_factory=list)
    checks: list[Check] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    timing_ms: int = 0


# --------------------------------------------------------------------------- #
# Detector manifest & health (spec 7.3)
# --------------------------------------------------------------------------- #


class MinInput(BaseModel):
    """Minimum input a detector needs to produce a meaningful signal."""

    model_config = ConfigDict(extra="forbid")

    min_text_codepoints: int | None = None
    min_bytes: int | None = None
    note: str | None = None


class DetectorManifest(BaseModel):
    """Self-description a detector must publish (spec 7.3)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    version: str
    display_name: str
    description: str
    evidence_class: EvidenceClass
    modalities: list[Modality]
    media_types: list[str] = Field(default_factory=list)
    execution: ExecutionLocation = ExecutionLocation.LOCAL
    privacy: PrivacyPosture = PrivacyPosture.ON_DEVICE
    min_input: MinInput = Field(default_factory=MinInput)
    config_schema: dict[str, Any] | None = None
    calibration: CalibrationRef | None = None
    enabled_by_default: bool = True
    requires_extra: str | None = None
    ruleset_version: str | None = None

    def ref(self) -> DetectorRef:
        """Build a :class:`DetectorRef` for signals/checks from this manifest."""
        return DetectorRef(
            id=self.id, version=self.version, ruleset_version=self.ruleset_version
        )

    def supports_media_type(self, media_type: str) -> bool:
        """Whether this detector should run against ``media_type``.

        If the manifest declares an explicit ``media_types`` allowlist, the type
        must be a member. Otherwise the type's coarse modality must be one the
        detector declares (``UNKNOWN`` in ``modalities`` means "any").
        """
        if self.media_types:
            return media_type in self.media_types
        modality = modality_for(media_type)
        return modality in self.modalities or Modality.UNKNOWN in self.modalities


class HealthStatus(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class DetectorHealth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detector_id: str
    status: HealthStatus
    detail: str | None = None
    version: str | None = None


# --------------------------------------------------------------------------- #
# Runtime types passed to detectors (not part of the serialized schema)
# --------------------------------------------------------------------------- #


class ContentInput(BaseModel):
    """Immutable input handed to detectors (spec 7.4 "immutable input objects").

    Large assets are referenced by a temporary ``path`` rather than copied; small
    inputs may be held in ``data``. ``filename_hint`` is informational only and is
    never used as a filesystem path (spec 12.2).
    """

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    modality: Modality
    media_type: str
    media_type_basis: str = "bytes"
    size_bytes: int
    sha256: str
    data: bytes | None = None
    path: Path | None = None
    text: str | None = None
    filename_hint: str | None = None

    def read_bytes(self) -> bytes:
        """Return the raw bytes, reading from the temp file if necessary."""
        if self.data is not None:
            return self.data
        if self.path is not None:
            return self.path.read_bytes()
        if self.text is not None:
            return self.text.encode("utf-8")
        return b""


class AnalysisContext(BaseModel):
    """Per-analysis policy and execution knobs (spec 7.4)."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    policy_id: str = "default"
    include_details: bool = False
    allow_remote: bool = False
    local_only: bool = False
    per_detector_timeout_s: float = 15.0
    requested_detectors: tuple[str, ...] | None = None
    detector_config: dict[str, Any] = Field(default_factory=dict)
    tmp_dir: Path | None = None

    def wants_detector(self, detector_id: str) -> bool:
        """Whether ``detector_id`` was explicitly requested (None == auto/all)."""
        if self.requested_detectors is None:
            return True
        return detector_id in self.requested_detectors


def utcnow_iso() -> str:
    """UTC timestamp in the ``Z`` form used across the API and CLI."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
