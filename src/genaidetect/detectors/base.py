"""Detector plugin protocol and shared base class (spec 7.3).

A detector is any object exposing a :class:`~genaidetect.models.DetectorManifest`
and two coroutines, ``analyze`` and ``health``. Built-in and third-party detectors
are discovered identically through the ``genaidetect.detectors`` entry-point group,
so the core dogfoods its own plugin protocol.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from genaidetect.models import (
    AnalysisContext,
    ContentInput,
    DetectorHealth,
    DetectorManifest,
    HealthStatus,
    Signal,
)


class DetectorSkip(Exception):
    """Raised by a detector that cannot produce evidence for a *known* reason.

    The orchestrator turns this into a ``skipped`` check (not an error and not an
    HTTP failure) carrying the machine-readable ``reason`` and human ``detail``.
    Use it for: optional dependency missing, adapter not configured, content too
    short, or an unsupported sub-format. Never use it for unexpected failures —
    let those propagate so they are recorded as ``error`` checks.
    """

    def __init__(self, reason: str, detail: str | None = None) -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


@runtime_checkable
class Detector(Protocol):
    """Structural type every detector must satisfy."""

    manifest: DetectorManifest

    async def analyze(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]: ...

    async def health(self) -> DetectorHealth: ...


class BaseDetector:
    """Convenience base providing a default :meth:`health` implementation.

    Subclasses set :attr:`manifest` and implement :meth:`analyze`. They should
    raise nothing for *content* problems (too short, unsupported): return an empty
    signal list instead, and let the orchestrator record the check outcome.
    """

    manifest: DetectorManifest

    async def analyze(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]:  # pragma: no cover - abstract
        raise NotImplementedError

    async def health(self) -> DetectorHealth:
        return DetectorHealth(
            detector_id=self.manifest.id,
            status=HealthStatus.HEALTHY,
            version=self.manifest.version,
        )
