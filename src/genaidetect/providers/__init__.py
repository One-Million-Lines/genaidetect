"""Remote provider verification adapters and their registry."""

from __future__ import annotations

from genaidetect.detectors.detector_registry import DetectorRegistry
from genaidetect.providers.base import ProviderAdapter

_default_provider_registry: DetectorRegistry | None = None


def default_provider_registry() -> DetectorRegistry:
    global _default_provider_registry
    if _default_provider_registry is None:
        registry = DetectorRegistry(group="genaidetect.providers")
        registry.load()
        _default_provider_registry = registry
    return _default_provider_registry


def reset_default_provider_registry() -> None:
    global _default_provider_registry
    _default_provider_registry = None


__all__ = [
    "ProviderAdapter",
    "default_provider_registry",
    "reset_default_provider_registry",
]
