"""SynthID Text watermark detector — customer-controlled mode (spec 5.4).

SynthID Text alters token-sampling probabilities during generation, leaving a
statistical pattern detectable **only** with the matching tokenizer, algorithm
configuration and keys. This detector therefore supports the *customer-controlled*
case: content generated through a pipeline the operator configured.

It deliberately does **not** attempt to detect Google's private production
watermark, Gemini output, or any provider mark for which no key/configuration was
supplied. Guessing provider marks with unrelated public keys is forbidden.

Security invariants (spec 5.4):

* Watermark keys are loaded from a secrets *reference* (env var / file path); the
  key material never appears in results, logs or configuration exports.
* Results expose only a non-secret ``key_id``.

This is an opt-in detector: it is disabled by default and requires the optional
``[synthid]`` extra. When the extra, a configuration, or a key is missing, it
raises :class:`DetectorSkip` with a precise reason.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from genaidetect.detectors.base import BaseDetector, DetectorSkip
from genaidetect.models import (
    AnalysisContext,
    CalibrationRef,
    ContentInput,
    DetectorHealth,
    DetectorManifest,
    DetectorRef,
    EvidenceClass,
    ExecutionLocation,
    HealthStatus,
    MinInput,
    Modality,
    PrivacyPosture,
    Signal,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)

_RULESET_VERSION = "2026-08-17"
_MIN_CODEPOINTS = 200  # SynthID Text needs a reasonable amount of varied text.

_LIMITATIONS = [
    "Detects only watermarks generated with the supplied key and configuration; "
    "it cannot detect provider production marks or unkeyed content.",
    "Detection weakens with heavy editing, paraphrasing or translation and is "
    "unreliable on short, factual or highly constrained text.",
]


def resolve_key_ref(key_ref: str) -> bytes | None:
    """Resolve a watermark key from a *reference*, never an inline value.

    Supported forms: ``env:NAME`` (or a bare env var name) and ``file:/path``.
    Returns the raw key bytes or ``None`` if the reference cannot be resolved.
    The returned value must never be logged or placed in a result.
    """
    if not key_ref:
        return None
    if key_ref.startswith("file:"):
        path = Path(key_ref[len("file:") :])
        return path.read_bytes() if path.exists() else None
    name = key_ref[len("env:") :] if key_ref.startswith("env:") else key_ref
    value = os.environ.get(name)
    return value.encode("utf-8") if value is not None else None


def build_watermark_signal(
    *,
    key_id: str,
    score: float,
    threshold: float,
    detector_ref: DetectorRef,
    calibration: CalibrationRef | None = None,
    detector_type: str = "weighted_mean",
) -> Signal:
    """Build an ``embedded_watermark`` signal from a detector score.

    Pure and testable; guarantees the signal exposes only the non-secret
    ``key_id`` and never any key material.
    """
    detected = score >= threshold
    return Signal(
        evidence_class=EvidenceClass.EMBEDDED_WATERMARK,
        supports=SignalSupports.SYNTHETIC_GENERATION if detected else SignalSupports.NONE,
        detector=detector_ref,
        status=SignalStatus.DETECTED if detected else SignalStatus.NOT_DETECTED,
        strength=SignalStrength.STRONG if detected else SignalStrength.INFORMATIONAL,
        score=round(float(score), 6),
        threshold=threshold,
        calibration=calibration,
        min_input=f"At least {_MIN_CODEPOINTS} code points of varied text.",
        details={"key_id": key_id, "detector_type": detector_type},
        limitations=list(_LIMITATIONS),
    )


class SynthidTextDetector(BaseDetector):
    """Customer-controlled SynthID Text watermark detection."""

    manifest = DetectorManifest(
        id="synthid_text",
        version="0.1.0",
        display_name="SynthID Text (customer-controlled)",
        description=(
            "Detects a customer-configured SynthID Text watermark using the matching "
            "tokenizer, keys and configuration. Opt-in; requires the 'synthid' extra."
        ),
        evidence_class=EvidenceClass.EMBEDDED_WATERMARK,
        modalities=[Modality.TEXT],
        execution=ExecutionLocation.LOCAL,
        privacy=PrivacyPosture.ON_DEVICE,
        min_input=MinInput(
            min_text_codepoints=_MIN_CODEPOINTS,
            note="SynthID Text works best on longer, varied responses.",
        ),
        enabled_by_default=False,
        requires_extra="synthid",
        ruleset_version=_RULESET_VERSION,
    )

    def _configurations(self, context: AnalysisContext) -> list[dict[str, Any]]:
        cfg = context.detector_config.get("synthid_text", {})
        return list(cfg.get("configurations", []) or [])

    async def analyze(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]:
        configurations = self._configurations(context)
        if not configurations:
            raise DetectorSkip(
                "not_configured",
                "No customer-controlled SynthID Text configuration is set.",
            )

        text = content.text or content.read_bytes().decode("utf-8", errors="ignore")
        if len(text) < _MIN_CODEPOINTS:
            raise DetectorSkip(
                "content_too_short",
                f"SynthID Text needs at least {_MIN_CODEPOINTS} code points.",
            )

        try:
            self._require_backend()
        except DetectorSkip:
            raise

        signals: list[Signal] = []
        for configuration in configurations:
            signals.append(self._detect_one(text, configuration))
        return signals

    def _require_backend(self) -> Any:
        try:
            import torch  # noqa: F401
            import transformers
        except ModuleNotFoundError as exc:
            raise DetectorSkip(
                "optional_dependency_missing",
                "SynthID Text requires the 'synthid' extra: "
                "pip install genaidetect[synthid]",
            ) from exc
        return transformers

    def _detect_one(self, text: str, configuration: dict[str, Any]) -> Signal:
        key_id = str(configuration.get("key_id", "unknown"))
        key_ref = str(configuration.get("key_ref", ""))
        key = resolve_key_ref(key_ref)
        if key is None:
            raise DetectorSkip(
                "watermark_key_unavailable",
                f"Watermark key for key_id={key_id!r} could not be resolved from its "
                "reference. Keys are never inlined in configuration.",
            )

        # Delegate the actual scoring to the Hugging Face / DeepMind implementation.
        # Wiring is intentionally isolated so the surrounding validation, secret
        # handling and result shaping are testable without the heavy ML stack.
        score = self._score_with_backend(text, configuration, key)
        threshold = float(configuration.get("threshold", 0.5))
        # Discard the key reference immediately; it must not linger in scope.
        del key
        return build_watermark_signal(
            key_id=key_id,
            score=score,
            threshold=threshold,
            detector_ref=self.manifest.ref(),
            detector_type=str(configuration.get("detector_type", "weighted_mean")),
            calibration=CalibrationRef(
                version=str(configuration.get("calibration_version", "uncalibrated")),
                operating_point=str(configuration.get("detector_type", "weighted_mean")),
            ),
        )

    def _score_with_backend(
        self, text: str, configuration: dict[str, Any], key: bytes
    ) -> float:  # pragma: no cover - requires the heavy synthid extra + model weights
        raise DetectorSkip(
            "backend_not_wired",
            "A concrete SynthID Text scoring backend must be provided for this "
            "configuration. Install the 'synthid' extra and supply a tokenizer/model "
            "matching the generation pipeline.",
        )

    async def health(self) -> DetectorHealth:
        try:
            import torch  # noqa: F401
            import transformers  # noqa: F401
        except ModuleNotFoundError:
            return DetectorHealth(
                detector_id=self.manifest.id,
                status=HealthStatus.UNAVAILABLE,
                detail="Install the 'synthid' extra to enable SynthID Text detection.",
                version=self.manifest.version,
            )
        return DetectorHealth(
            detector_id=self.manifest.id,
            status=HealthStatus.DEGRADED,
            detail="Backend present; per-configuration scoring must be wired.",
            version=self.manifest.version,
        )
