"""Remote provider verification adapters (spec 5.5).

Provider adapters are *remote detectors*: they satisfy the same
:class:`~genaidetect.detectors.base.Detector` protocol but declare
``execution=REMOTE`` and emit ``provider_attestation`` evidence. They are
**disabled unless configured** and only run when both the deployment
(``remote_adapters_enabled``) and the request (``allow_remote``) permit it.

Every adapter must declare the data-flow reality: whether content leaves the
deployment, required credentials, sizes, rate limits, coverage and known
limitations. genaidetect never automates or scrapes providers' consumer
verification web pages.
"""

from __future__ import annotations

from genaidetect.detectors.base import BaseDetector, DetectorSkip
from genaidetect.models import (
    AnalysisContext,
    ContentInput,
    DetectorHealth,
    HealthStatus,
    Signal,
)


class ProviderAdapter(BaseDetector):
    """Base class for remote provider adapters.

    Subclasses set :attr:`manifest` (with ``execution=REMOTE``) and implement
    :meth:`_verify`. The base :meth:`analyze` enforces the gate: it raises
    :class:`DetectorSkip` unless remote calls are permitted and the adapter is
    configured, so a placeholder adapter safely reports ``skipped`` in results.
    """

    #: The setting key (under ``detectors.<key>``) that configures this adapter.
    config_key: str = ""

    def _is_configured(self, context: AnalysisContext) -> bool:
        cfg = context.detector_config.get(self.config_key or self.manifest.id, {})
        return bool(cfg.get("enabled")) and bool(cfg.get("credentials_ref"))

    async def analyze(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]:
        if context.local_only or not context.allow_remote:
            raise DetectorSkip(
                "remote_not_permitted",
                "Remote provider calls are disabled for this analysis.",
            )
        if not self._is_configured(context):
            raise DetectorSkip(
                "provider_adapter_not_configured",
                f"The {self.manifest.display_name} adapter is not configured.",
            )
        return await self._verify(content, context)

    async def _verify(
        self, content: ContentInput, context: AnalysisContext
    ) -> list[Signal]:  # pragma: no cover - implemented per provider
        raise DetectorSkip(
            "adapter_not_implemented",
            f"{self.manifest.display_name} verification is not yet implemented.",
        )

    async def health(self) -> DetectorHealth:
        return DetectorHealth(
            detector_id=self.manifest.id,
            status=HealthStatus.DEGRADED,
            detail="Remote adapter; disabled unless configured and permitted.",
            version=self.manifest.version,
        )
