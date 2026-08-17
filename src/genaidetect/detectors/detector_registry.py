"""Detector discovery via package entry points (spec 7.3).

Built-in and third-party detectors register under the ``genaidetect.detectors``
entry-point group. A hardened deployment may pass an ``allowlist`` so only vetted
detector ids are ever instantiated. Import failures (e.g. a plugin whose optional
dependency is absent) are captured, not raised, so one broken plugin can never
take down discovery.
"""

from __future__ import annotations

from importlib import metadata

from genaidetect.detectors.base import Detector


class DetectorRegistry:
    """Lazily-populated registry of installed detectors (or providers)."""

    def __init__(self, group: str = "genaidetect.detectors") -> None:
        self._group = group
        self._detectors: dict[str, Detector] = {}
        self.load_errors: dict[str, str] = {}
        self._loaded = False

    def load(
        self,
        *,
        allowlist: list[str] | None = None,
        disabled: list[str] | None = None,
    ) -> None:
        """Discover and instantiate detectors from entry points."""
        self._detectors.clear()
        self.load_errors.clear()
        disabled_set = set(disabled or [])
        entry_points = metadata.entry_points(group=self._group)

        for entry in entry_points:
            if allowlist is not None and entry.name not in allowlist:
                continue
            if entry.name in disabled_set:
                continue
            try:
                cls = entry.load()
                instance = cls()
            except Exception as exc:
                self.load_errors[entry.name] = f"{type(exc).__name__}: {exc}"
                continue
            if not isinstance(instance, Detector):
                self.load_errors[entry.name] = "does not implement the Detector protocol"
                continue
            self._detectors[instance.manifest.id] = instance
        self._loaded = True

    def ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()

    def all(self) -> list[Detector]:
        self.ensure_loaded()
        return list(self._detectors.values())

    def get(self, detector_id: str) -> Detector | None:
        self.ensure_loaded()
        return self._detectors.get(detector_id)

    def ids(self) -> list[str]:
        self.ensure_loaded()
        return sorted(self._detectors)

    def applicable(self, media_type: str) -> list[Detector]:
        """Detectors whose manifest declares support for ``media_type``."""
        self.ensure_loaded()
        return [
            det
            for det in self._detectors.values()
            if det.manifest.supports_media_type(media_type)
        ]

    @classmethod
    def from_instances(cls, instances: list[Detector]) -> DetectorRegistry:
        """Build a registry from ready detector instances (used by tests)."""
        registry = cls()
        registry._detectors = {inst.manifest.id: inst for inst in instances}
        registry._loaded = True
        return registry


# Process-wide default registry. Tests build their own to stay isolated.
_default_registry: DetectorRegistry | None = None


def default_registry() -> DetectorRegistry:
    global _default_registry
    if _default_registry is None:
        _default_registry = DetectorRegistry()
        _default_registry.load()
    return _default_registry


def reset_default_registry() -> None:
    """Drop the cached registry (used by tests and after config changes)."""
    global _default_registry
    _default_registry = None
