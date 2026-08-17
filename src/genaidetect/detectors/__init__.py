"""Built-in detectors and the detector plugin registry.

Detectors are discovered through the ``genaidetect.detectors`` entry-point group
(see :mod:`genaidetect.detectors.detector_registry`). The built-ins are registered
in ``pyproject.toml`` exactly as a third-party plugin would be.
"""

from __future__ import annotations

from genaidetect.detectors.base import BaseDetector, Detector, DetectorSkip
from genaidetect.detectors.detector_registry import (
    DetectorRegistry,
    default_registry,
    reset_default_registry,
)

__all__ = [
    "BaseDetector",
    "Detector",
    "DetectorRegistry",
    "DetectorSkip",
    "default_registry",
    "reset_default_registry",
]
