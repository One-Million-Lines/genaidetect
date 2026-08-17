"""Analysis orchestration (spec 5.2, 7.4).

The orchestrator computes a content digest, determines the real media type from
bytes, enforces size limits, selects compatible detectors and provider adapters,
runs the independent ones concurrently under per-detector deadlines, normalizes
their output into the common evidence schema, applies the decision policy and
returns a fully-populated :class:`~genaidetect.models.AnalysisResult` — including
the detectors that ran, were skipped or failed, with versions.

Uploaded bytes are treated as hostile: they are written to a per-analysis
temporary directory with restrictive permissions and deleted afterwards; filenames
are only ever kept as a sanitized, informational hint and never used as paths.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from genaidetect.config import Settings, load_settings
from genaidetect.detectors.base import Detector, DetectorSkip
from genaidetect.detectors.detector_registry import DetectorRegistry, default_registry
from genaidetect.errors import ContentTooLargeError, InvalidInputError
from genaidetect.hashing import sha256_bytes
from genaidetect.mime import Modality, detect_media_type, modality_for
from genaidetect.models import (
    AnalysisContext,
    AnalysisResult,
    Check,
    CheckStatus,
    ContentInput,
    InputDescriptor,
    Signal,
    TextStatistics,
)
from genaidetect.policy import decide
from genaidetect.providers import default_provider_registry

# Inputs at or below this size stay in memory; larger ones go to a temp file.
_INMEMORY_LIMIT = 8 * 1024 * 1024
_FILENAME_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_filename(name: str | None) -> str | None:
    """Return a display-only, path-free version of a client filename (spec 12.2).

    The result is informational only and is never used as a filesystem path. The
    allowlist regex neutralizes both POSIX and Windows separators and traversal.
    """
    if not name:
        return None
    cleaned = _FILENAME_SAFE.sub("_", name).strip("._")
    return cleaned[:128] or None


def _text_statistics(text: str, text_detectors: list[Detector]) -> TextStatistics:
    codepoints = len(text)
    too_short = [
        det.manifest.id
        for det in text_detectors
        if (mn := det.manifest.min_input.min_text_codepoints)
        and codepoints < mn
    ]
    return TextStatistics(
        codepoint_count=codepoints,
        byte_length=len(text.encode("utf-8")),
        whitespace_normalized_length=len(" ".join(text.split())),
        too_short_for=sorted(too_short),
        normalization_performed=False,
    )


class Orchestrator:
    """Runs a full analysis over one :class:`ContentInput`."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        detector_registry: DetectorRegistry | None = None,
        provider_registry: DetectorRegistry | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self._detectors = detector_registry or default_registry()
        self._providers = provider_registry or default_provider_registry()

    # -- detector configuration / selection -------------------------------- #

    def _detector_config(self) -> dict[str, dict[str, Any]]:
        cfg = self.settings
        synthid = [c.model_dump() for c in cfg.detectors.synthid_configurations]
        return {
            "c2pa": {
                "verify_trust": cfg.c2pa.verify_trust,
                "trust_list": cfg.c2pa.trust_list,
                "fetch_remote_manifests": cfg.c2pa.fetch_remote_manifests,
            },
            "synthid_text": {"configurations": synthid},
        }

    def _candidates(self) -> list[Detector]:
        allow = self.settings.detectors.allowlist
        disabled = set(self.settings.detectors.disabled)
        result: list[Detector] = []
        for det in [*self._detectors.all(), *self._providers.all()]:
            det_id = det.manifest.id
            if allow is not None and det_id not in allow:
                continue
            if det_id in disabled:
                continue
            result.append(det)
        return result

    def _select(
        self, media_type: str, context: AnalysisContext
    ) -> tuple[list[Detector], list[Check]]:
        """Return the detectors to run plus checks for requested-but-unavailable ones."""
        selected: list[Detector] = []
        omitted_checks: list[Check] = []
        candidates = {d.manifest.id: d for d in self._candidates()}

        applicable_ids = {
            det_id
            for det_id, det in candidates.items()
            if det.manifest.supports_media_type(media_type)
        }

        if context.requested_detectors is not None:
            for det_id in context.requested_detectors:
                det = candidates.get(det_id)
                if det is None:
                    omitted_checks.append(
                        Check(
                            detector_id=det_id,
                            status=CheckStatus.SKIPPED,
                            reason="detector_not_installed",
                        )
                    )
                elif det_id not in applicable_ids:
                    omitted_checks.append(
                        Check(
                            detector_id=det_id,
                            status=CheckStatus.NOT_APPLICABLE,
                            reason="incompatible_media_type",
                            detail=f"{det_id} does not support {media_type}.",
                        )
                    )
                else:
                    selected.append(det)
            return selected, omitted_checks

        # Auto selection: applicable detectors that are enabled by default OR
        # explicitly configured (e.g. a SynthID configuration is present).
        for det_id in applicable_ids:
            det = candidates[det_id]
            manifest = det.manifest
            configured = self._is_configured(det_id)
            if not manifest.enabled_by_default and not configured:
                continue
            selected.append(det)
        return selected, omitted_checks

    def _is_configured(self, detector_id: str) -> bool:
        if detector_id == "synthid_text":
            return bool(self.settings.detectors.synthid_configurations)
        return False

    # -- execution --------------------------------------------------------- #

    async def _run_detector(
        self, det: Detector, content: ContentInput, context: AnalysisContext
    ) -> tuple[list[Signal], Check]:
        det_id = det.manifest.id
        started = time.perf_counter()
        try:
            signals = await asyncio.wait_for(
                det.analyze(content, context),
                timeout=context.per_detector_timeout_s,
            )
            elapsed = int((time.perf_counter() - started) * 1000)
            return signals, Check(
                detector_id=det_id, status=CheckStatus.COMPLETED, timing_ms=elapsed
            )
        except DetectorSkip as skip:
            elapsed = int((time.perf_counter() - started) * 1000)
            return [], Check(
                detector_id=det_id,
                status=CheckStatus.SKIPPED,
                reason=skip.reason,
                detail=skip.detail,
                timing_ms=elapsed,
            )
        except TimeoutError:
            elapsed = int((time.perf_counter() - started) * 1000)
            return [], Check(
                detector_id=det_id,
                status=CheckStatus.TIMEOUT,
                reason="detector_timeout",
                detail=f"Exceeded {context.per_detector_timeout_s:g}s deadline.",
                timing_ms=elapsed,
            )
        except Exception as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            return [], Check(
                detector_id=det_id,
                status=CheckStatus.ERROR,
                reason="detector_error",
                detail=f"{type(exc).__name__}: {exc}",
                timing_ms=elapsed,
            )

    async def run(self, content: ContentInput, context: AnalysisContext) -> AnalysisResult:
        started = time.perf_counter()
        selected, checks = self._select(content.media_type, context)

        results = await asyncio.gather(
            *(self._run_detector(det, content, context) for det in selected)
        )
        signals: list[Signal] = []
        for det_signals, check in results:
            signals.extend(det_signals)
            checks.append(check)

        completed = sum(1 for c in checks if c.status == CheckStatus.COMPLETED)
        outcome = decide(
            signals,
            completed_checks=completed,
            applicable_detectors=len(selected),
            policy_id=context.policy_id,
        )

        # The provider is promoted to the top level; strip the internal channel.
        for signal in outcome.ordered_signals:
            signal.details.pop("_provider", None)

        input_descriptor = self._describe_input(content, selected)
        elapsed = int((time.perf_counter() - started) * 1000)
        return AnalysisResult(
            input=input_descriptor,
            decision=outcome.decision,
            confidence_label=outcome.confidence_label,
            provider=outcome.provider,
            signals=outcome.ordered_signals,
            checks=sorted(checks, key=lambda c: c.detector_id),
            limitations=outcome.limitations,
            timing_ms=elapsed,
        )

    def _describe_input(
        self, content: ContentInput, selected: list[Detector]
    ) -> InputDescriptor:
        text_stats = None
        if content.modality == Modality.TEXT and content.text is not None:
            text_detectors = [
                d for d in selected if Modality.TEXT in d.manifest.modalities
            ]
            text_stats = _text_statistics(content.text, text_detectors)
        return InputDescriptor(
            media_type=content.media_type,
            media_type_basis=content.media_type_basis,
            modality=content.modality,
            size_bytes=content.size_bytes,
            sha256=content.sha256,
            text_statistics=text_stats,
        )


# --------------------------------------------------------------------------- #
# Content-input construction
# --------------------------------------------------------------------------- #


def build_text_input(text: str, settings: Settings) -> ContentInput:
    if not isinstance(text, str):
        raise InvalidInputError("Text input must be a string.")
    if len(text) > settings.analysis.max_text_codepoints:
        raise ContentTooLargeError(
            f"Text exceeds {settings.analysis.max_text_codepoints} code points."
        )
    data = text.encode("utf-8")
    return ContentInput(
        modality=Modality.TEXT,
        media_type="text/plain",
        media_type_basis="declared",
        size_bytes=len(data),
        sha256=sha256_bytes(data),
        text=text,
    )


def build_bytes_input(
    data: bytes,
    settings: Settings,
    *,
    declared_media_type: str | None = None,
    filename: str | None = None,
    tmp_dir: Path | None = None,
) -> ContentInput:
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidInputError("Binary input must be bytes.")
    data = bytes(data)
    max_bytes = settings.server.max_upload_bytes
    if len(data) > max_bytes:
        raise ContentTooLargeError(f"Input exceeds {max_bytes} bytes.")

    media_type, basis = detect_media_type(data, declared=declared_media_type)
    modality = modality_for(media_type)
    if modality == Modality.TEXT:
        text = data.decode("utf-8", errors="replace")
        return ContentInput(
            modality=modality,
            media_type=media_type,
            media_type_basis=basis,
            size_bytes=len(data),
            sha256=sha256_bytes(data),
            data=data,
            text=text,
            filename_hint=_sanitize_filename(filename),
        )

    path: Path | None = None
    held: bytes | None = data
    if len(data) > _INMEMORY_LIMIT and tmp_dir is not None:
        path = _write_secure_temp(data, tmp_dir)
        held = None
    return ContentInput(
        modality=modality,
        media_type=media_type,
        media_type_basis=basis,
        size_bytes=len(data),
        sha256=sha256_bytes(data),
        data=held,
        path=path,
        filename_hint=_sanitize_filename(filename),
    )


def _write_secure_temp(data: bytes, tmp_dir: Path) -> Path:
    """Write ``data`` to a 0600 file in ``tmp_dir`` (spec 12.2)."""
    fd, name = tempfile.mkstemp(dir=tmp_dir, prefix="asset-")
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    path = Path(name)
    path.chmod(0o600)
    return path


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


def _context(
    settings: Settings,
    *,
    detectors: list[str] | None,
    policy: str | None,
    include_details: bool,
    allow_remote: bool,
    local_only: bool,
    timeout: float | None,
    tmp_dir: Path | None,
) -> AnalysisContext:
    return AnalysisContext(
        policy_id=policy or settings.analysis.default_policy,
        include_details=include_details,
        allow_remote=allow_remote and settings.analysis.remote_adapters_enabled,
        local_only=local_only,
        per_detector_timeout_s=timeout or settings.analysis.per_detector_timeout_s,
        requested_detectors=tuple(detectors) if detectors else None,
        detector_config={},
    )


async def analyze_text_async(
    text: str,
    *,
    settings: Settings | None = None,
    detectors: list[str] | None = None,
    policy: str | None = None,
    include_details: bool = False,
) -> AnalysisResult:
    settings = settings or load_settings()
    orch = Orchestrator(settings)
    context = _context(
        settings,
        detectors=detectors,
        policy=policy,
        include_details=include_details,
        allow_remote=False,
        local_only=True,
        timeout=None,
        tmp_dir=None,
    )
    context = context.model_copy(update={"detector_config": orch._detector_config()})
    content = build_text_input(text, settings)
    return await orch.run(content, context)


async def analyze_bytes_async(
    data: bytes,
    *,
    settings: Settings | None = None,
    declared_media_type: str | None = None,
    filename: str | None = None,
    detectors: list[str] | None = None,
    policy: str | None = None,
    include_details: bool = False,
    allow_remote: bool = False,
) -> AnalysisResult:
    settings = settings or load_settings()
    orch = Orchestrator(settings)
    tmp_dir = Path(tempfile.mkdtemp(prefix="genaidetect-"))
    try:
        content = build_bytes_input(
            data,
            settings,
            declared_media_type=declared_media_type,
            filename=filename,
            tmp_dir=tmp_dir,
        )
        context = _context(
            settings,
            detectors=detectors,
            policy=policy,
            include_details=include_details,
            allow_remote=allow_remote,
            local_only=not allow_remote,
            timeout=None,
            tmp_dir=tmp_dir,
        )
        context = context.model_copy(
            update={"detector_config": orch._detector_config(), "tmp_dir": tmp_dir}
        )
        return await orch.run(content, context)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def analyze_text(
    text: str,
    *,
    settings: Settings | None = None,
    detectors: list[str] | None = None,
    policy: str | None = None,
    include_details: bool = False,
) -> AnalysisResult:
    """Analyze a text string and return an :class:`AnalysisResult` (sync)."""
    return asyncio.run(
        analyze_text_async(
            text,
            settings=settings,
            detectors=detectors,
            policy=policy,
            include_details=include_details,
        )
    )


def analyze_bytes(
    data: bytes,
    *,
    settings: Settings | None = None,
    declared_media_type: str | None = None,
    filename: str | None = None,
    detectors: list[str] | None = None,
    policy: str | None = None,
    include_details: bool = False,
    allow_remote: bool = False,
) -> AnalysisResult:
    """Analyze raw bytes and return an :class:`AnalysisResult` (sync)."""
    return asyncio.run(
        analyze_bytes_async(
            data,
            settings=settings,
            declared_media_type=declared_media_type,
            filename=filename,
            detectors=detectors,
            policy=policy,
            include_details=include_details,
            allow_remote=allow_remote,
        )
    )


def analyze_file(
    path: str | os.PathLike[str],
    *,
    settings: Settings | None = None,
    detectors: list[str] | None = None,
    policy: str | None = None,
    include_details: bool = False,
    allow_remote: bool = False,
) -> AnalysisResult:
    """Read a file from disk and analyze it (sync)."""
    file_path = Path(path)
    data = file_path.read_bytes()
    return analyze_bytes(
        data,
        settings=settings,
        filename=file_path.name,
        detectors=detectors,
        policy=policy,
        include_details=include_details,
        allow_remote=allow_remote,
    )
