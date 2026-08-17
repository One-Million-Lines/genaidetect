"""C2PA / Content Credentials detector (spec 5.3).

C2PA is a provenance standard, **not** an AI classifier. This detector validates a
manifest's structure, content binding, signature and trust chain, and — only when
a manifest is *trusted* — maps standard digital-source-type assertions to a
provider-generation claim.

The heavy lifting is delegated to the official CAI ``c2pa-python`` binding (the
optional ``[c2pa]`` extra), which is backed by ``c2pa-rs``. When that binding is
not installed the detector raises :class:`DetectorSkip` so the orchestrator records
a skipped check rather than failing.

The *interpretation* of a manifest store — the part that decides what a state means
— lives in the pure, binding-free functions :func:`extract_findings` and
:func:`interpret_findings`, which are exhaustively unit-tested against the C2PA
conformance states (absent, valid-untrusted, trusted, tampered, malformed).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from genaidetect.detectors.base import BaseDetector, DetectorSkip
from genaidetect.models import (
    AnalysisContext,
    AttributionBasis,
    ContentInput,
    DetectorHealth,
    DetectorManifest,
    EvidenceClass,
    ExecutionLocation,
    HealthStatus,
    Modality,
    PrivacyPosture,
    ProviderRef,
    Signal,
    SignalStatus,
    SignalStrength,
    SignalSupports,
)

_RULESET_VERSION = "2026-08-17"

# IPTC digital-source-type code points that indicate generative-AI involvement.
_AI_SOURCE_TYPES = {
    "trainedAlgorithmicMedia",
    "compositeWithTrainedAlgorithmicMedia",
    "algorithmicMedia",
}
_HUMAN_SOURCE_TYPES = {
    "digitalCapture",
    "negativeFilm",
    "positiveFilm",
    "print",
    "minorHumanEdits",
    "compositeCapture",
}

# Only used when a manifest is *trusted*. Attribution basis is trusted_c2pa_signer;
# a provider name is NEVER derived from an untrusted or unverified signer.
_TRUSTED_SIGNER_PROVIDERS: tuple[tuple[str, str, str], ...] = (
    ("openai", "openai", "OpenAI"),
    ("google", "google", "Google"),
    ("deepmind", "google", "Google"),
    ("adobe", "adobe", "Adobe"),
    ("microsoft", "microsoft", "Microsoft"),
    ("truepic", "truepic", "Truepic"),
    ("leica", "leica", "Leica"),
    ("anthropic", "anthropic", "Anthropic"),
)

_LIMITATIONS_TRUSTED = [
    "A trusted manifest attests provenance for this asset; it does not establish "
    "factual accuracy, ownership or authorship identity.",
]
_LIMITATIONS_UNTRUSTED = [
    "The manifest is cryptographically valid but its signer is not in the "
    "configured trust list, so provider identity is not asserted.",
]
_LIMITATIONS_INVALID = [
    "Provenance is present but validation failed; treat any embedded claims as "
    "unverified.",
]


@dataclass
class C2paFindings:
    """Binding-agnostic summary of a manifest store, ready for interpretation."""

    present: bool
    well_formed: bool = True
    validation_state: str | None = None  # "Trusted" | "Valid" | "Invalid" | None
    signature_valid: bool | None = None
    content_binding_valid: bool | None = None
    trust_trusted: bool | None = None
    digital_source_type: str | None = None
    claim_generator: str | None = None
    signer_issuer: str | None = None
    actions: list[str] = field(default_factory=list)
    ingredient_count: int = 0
    validation_codes: list[str] = field(default_factory=list)


def _sanitize(value: Any, limit: int = 200) -> str | None:
    """Sanitize an extracted string before it can reach logs or output (spec 5.3)."""
    if value is None:
        return None
    text = str(value)
    # Strip control/invisible characters; cap length.
    cleaned = "".join(ch for ch in text if ch.isprintable())
    return cleaned[:limit] if cleaned else None


def _short_source_type(raw: str | None) -> str | None:
    if not raw:
        return None
    return raw.rstrip("/").rsplit("/", 1)[-1]


def extract_findings(manifest_store: dict[str, Any]) -> C2paFindings:
    """Parse a c2pa-python manifest-store JSON dict into :class:`C2paFindings`.

    Pure and binding-free so every C2PA state can be unit-tested from fixtures.
    """
    manifests = manifest_store.get("manifests") or {}
    active_id = manifest_store.get("active_manifest")
    active = manifests.get(active_id) if active_id else None
    if active is None and manifests:
        active = next(iter(manifests.values()))
    if active is None:
        return C2paFindings(present=False)

    codes = [
        str(item.get("code", ""))
        for item in (manifest_store.get("validation_status") or [])
        if item.get("code")
    ]
    lowered = [c.lower() for c in codes]

    state = manifest_store.get("validation_state")

    def _any(needles: tuple[str, ...]) -> bool:
        return any(any(n in c for n in needles) for c in lowered)

    # Content-binding failures are hash mismatches (dataHash / bmffHash / boxHash);
    # keep these distinct from a signature mismatch so the two states don't blur.
    content_binding_valid = not _any(("datahash", "bmffhash", "boxhash", "hasheduri"))
    signature_valid = not _any(
        ("claimsignature", "signature.mismatch", "signature.missing", "signingcredential.invalid")
    )
    if state == "Invalid" and not codes:
        signature_valid = False
    trusted = state == "Trusted" or _any(("credential.trusted", "signingcredential.trusted"))

    # Digital source type + actions from the c2pa.actions assertion.
    digital_source_type: str | None = None
    actions: list[str] = []
    for assertion in active.get("assertions", []) or []:
        label = assertion.get("label", "")
        data = assertion.get("data", {}) or {}
        if label.startswith("c2pa.actions"):
            for action in data.get("actions", []) or []:
                name = _sanitize(action.get("action"))
                if name:
                    actions.append(name)
                dst = action.get("digitalSourceType") or action.get("digital_source_type")
                if dst:
                    digital_source_type = _short_source_type(str(dst))
        if not digital_source_type:
            dst = data.get("digitalSourceType")
            if dst:
                digital_source_type = _short_source_type(str(dst))

    signature_info = active.get("signature_info", {}) or {}
    return C2paFindings(
        present=True,
        well_formed=True,
        validation_state=state,
        signature_valid=signature_valid,
        content_binding_valid=content_binding_valid,
        trust_trusted=trusted,
        digital_source_type=digital_source_type,
        claim_generator=_sanitize(active.get("claim_generator")),
        signer_issuer=_sanitize(signature_info.get("issuer")),
        actions=actions,
        ingredient_count=len(active.get("ingredients", []) or []),
        validation_codes=codes,
    )


def _provider_for_signer(issuer: str | None) -> ProviderRef | None:
    if not issuer:
        return None
    lowered = issuer.lower()
    for needle, provider_id, display in _TRUSTED_SIGNER_PROVIDERS:
        if needle in lowered:
            return ProviderRef(
                id=provider_id,
                display_name=display,
                attribution_basis=AttributionBasis.TRUSTED_C2PA_SIGNER,
            )
    return None


def interpret_findings(
    findings: C2paFindings,
    *,
    verify_trust: bool = True,
    detector_ref: Any = None,
    include_details: bool = False,
) -> tuple[Signal | None, ProviderRef | None]:
    """Turn :class:`C2paFindings` into a signal (and provider, when trusted).

    Returns ``(None, None)`` when no manifest is present — the orchestrator then
    records a completed check meaning "no manifest found". This function is pure
    and the primary unit under test for C2PA conformance.
    """
    if not findings.present:
        return None, None

    from genaidetect.models import DetectorRef

    ref = detector_ref or DetectorRef(
        id="c2pa", version="1.0.0", ruleset_version=_RULESET_VERSION
    )

    source_type = findings.digital_source_type
    is_ai = source_type in _AI_SOURCE_TYPES if source_type else False
    is_human_origin = source_type in _HUMAN_SOURCE_TYPES if source_type else False

    details: dict[str, Any] = {
        "digital_source_type": source_type,
        "actions": findings.actions[:16],
        "ingredient_count": findings.ingredient_count,
    }
    if include_details:
        details["claim_generator"] = findings.claim_generator
        details["signer_issuer"] = findings.signer_issuer
        details["validation_codes"] = findings.validation_codes

    # 1. Malformed / structurally broken manifest.
    if not findings.well_formed:
        details["manifest_state"] = "malformed"
        return (
            Signal(
                evidence_class=EvidenceClass.SIGNED_PROVENANCE,
                supports=SignalSupports.NONE,
                detector=ref,
                status=SignalStatus.ERROR,
                strength=SignalStrength.INFORMATIONAL,
                details=details,
                limitations=list(_LIMITATIONS_INVALID),
            ),
            None,
        )

    # 2. Content binding failed → asset was modified after signing (tampering).
    if findings.content_binding_valid is False:
        details["manifest_state"] = "content_binding_invalid"
        details["content_binding"] = "invalid"
        return (
            Signal(
                evidence_class=EvidenceClass.SIGNED_PROVENANCE,
                supports=SignalSupports.TAMPERING,
                detector=ref,
                status=SignalStatus.DETECTED,
                strength=SignalStrength.STRONG,
                details=details,
                limitations=list(_LIMITATIONS_INVALID),
            ),
            None,
        )

    # 3. Signature itself invalid.
    if findings.signature_valid is False:
        details["manifest_state"] = "signature_invalid"
        details["signature"] = "invalid"
        return (
            Signal(
                evidence_class=EvidenceClass.SIGNED_PROVENANCE,
                supports=SignalSupports.NONE,
                detector=ref,
                status=SignalStatus.DETECTED,
                strength=SignalStrength.WEAK,
                details=details,
                limitations=list(_LIMITATIONS_INVALID),
            ),
            None,
        )

    # From here the manifest is at least "Valid" (signature + binding good).
    trusted = bool(findings.trust_trusted) if verify_trust else True
    details["signature"] = "valid"
    details["content_binding"] = "valid"
    details["trust_chain"] = "trusted" if findings.trust_trusted else "untrusted"

    # 4. Valid but signer not in trust list (only relevant when verifying trust).
    if verify_trust and not trusted:
        details["manifest_state"] = "valid_untrusted"
        supports = SignalSupports.SYNTHETIC_GENERATION if is_ai else SignalSupports.NONE
        return (
            Signal(
                evidence_class=EvidenceClass.SIGNED_PROVENANCE,
                supports=supports,
                detector=ref,
                status=SignalStatus.DETECTED,
                strength=SignalStrength.STRONG,
                details=details,
                limitations=list(_LIMITATIONS_UNTRUSTED),
            ),
            None,
        )

    # 5. Trusted (or trust-checking disabled and manifest valid).
    details["manifest_state"] = "trusted"
    if is_human_origin:
        details["origin"] = "capture"
    provider = _provider_for_signer(findings.signer_issuer) if findings.trust_trusted else None
    if is_ai:
        return (
            Signal(
                evidence_class=EvidenceClass.SIGNED_PROVENANCE,
                supports=SignalSupports.SYNTHETIC_GENERATION,
                detector=ref,
                status=SignalStatus.DETECTED,
                strength=SignalStrength.VERIFIED,
                details=details,
                limitations=list(_LIMITATIONS_TRUSTED),
            ),
            provider,
        )
    return (
        Signal(
            evidence_class=EvidenceClass.SIGNED_PROVENANCE,
            supports=SignalSupports.AUTHENTIC_PROVENANCE,
            detector=ref,
            status=SignalStatus.DETECTED,
            strength=SignalStrength.VERIFIED,
            details=details,
            limitations=list(_LIMITATIONS_TRUSTED),
        ),
        provider,
    )


class C2paDetector(BaseDetector):
    """Validates C2PA / Content Credentials via the official CAI binding."""

    manifest = DetectorManifest(
        id="c2pa",
        version="1.0.0",
        display_name="C2PA / Content Credentials",
        description=(
            "Validates manifest structure, content binding, signature and trust "
            "chain; maps trusted digital-source-type assertions to provider claims."
        ),
        evidence_class=EvidenceClass.SIGNED_PROVENANCE,
        modalities=[Modality.IMAGE, Modality.AUDIO, Modality.VIDEO, Modality.DOCUMENT],
        execution=ExecutionLocation.LOCAL,
        privacy=PrivacyPosture.ON_DEVICE,
        enabled_by_default=True,
        requires_extra="c2pa",
        ruleset_version=_RULESET_VERSION,
    )

    def _load_binding(self) -> Any:
        try:
            import c2pa
        except ModuleNotFoundError as exc:
            raise DetectorSkip(
                "optional_dependency_missing",
                "C2PA validation requires the 'c2pa' extra: pip install genaidetect[c2pa]",
            ) from exc
        return c2pa

    def _read_manifest_store(self, c2pa: Any, content: ContentInput) -> dict[str, Any] | None:
        import io
        import json

        data = content.read_bytes()
        # The c2pa-python Reader API has evolved; try the modern stream form first,
        # then fall back to older signatures. Any failure to *parse* is treated as
        # a malformed manifest, not a crash. A genuinely absent manifest returns
        # None (a completed check that found nothing), never a skip.
        reader = None
        attempts: list[Callable[[], Any]] = [
            lambda: c2pa.Reader(content.media_type, data),
            lambda: c2pa.Reader.from_bytes(content.media_type, data),
            lambda: c2pa.Reader(content.media_type, io.BytesIO(data)),
        ]
        for attempt in attempts:
            try:
                reader = attempt()
                break
            except AttributeError:
                continue
            except Exception as exc:
                message = str(exc).lower()
                absent_markers = (
                    "no claim",
                    "no manifest",
                    "manifest not found",
                    "no embedded",
                    "not found",
                )
                if any(marker in message for marker in absent_markers):
                    return None
                raise
        if reader is None:  # pragma: no cover - depends on installed binding
            return None
        raw = reader.json()
        return json.loads(raw) if isinstance(raw, str) else dict(raw)

    async def analyze(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]:
        c2pa = self._load_binding()
        c2pa_cfg = context.detector_config.get("c2pa", {})
        verify_trust = bool(c2pa_cfg.get("verify_trust", True))
        try:
            manifest_store = self._read_manifest_store(c2pa, content)
        except Exception as exc:
            findings = C2paFindings(present=True, well_formed=False)
            _ = exc
            signal, _provider = interpret_findings(
                findings,
                verify_trust=verify_trust,
                detector_ref=self.manifest.ref(),
                include_details=context.include_details,
            )
            return [signal] if signal else []

        # No manifest present: a completed check that found nothing (not a skip).
        if manifest_store is None:
            return []

        findings = extract_findings(manifest_store)
        if not findings.present:
            return []

        signal, provider = interpret_findings(
            findings,
            verify_trust=verify_trust,
            detector_ref=self.manifest.ref(),
            include_details=context.include_details,
        )
        if signal is None:
            return []
        if provider is not None:
            # Provider is surfaced through the signal's details so the orchestrator
            # can promote it to the top-level result when the decision warrants.
            signal.details["_provider"] = provider.model_dump()
        return [signal]

    async def health(self) -> DetectorHealth:
        try:
            import c2pa  # noqa: F401
        except ModuleNotFoundError:
            return DetectorHealth(
                detector_id=self.manifest.id,
                status=HealthStatus.UNAVAILABLE,
                detail="Install the 'c2pa' extra to enable C2PA validation.",
                version=self.manifest.version,
            )
        return DetectorHealth(
            detector_id=self.manifest.id,
            status=HealthStatus.HEALTHY,
            version=self.manifest.version,
        )
