"""genaidetect — open-source content provenance and synthetic-content signal analyzer.

The guiding principle of this project is: *report what can be demonstrated, never
turn missing evidence into proof of human authorship.* There is deliberately no
``human_generated`` decision anywhere in this codebase.
"""

from __future__ import annotations

__all__ = [
    "SCHEMA_VERSION",
    "__version__",
    "analyze_bytes",
    "analyze_text",
]

__version__ = "0.1.0"

# The canonical result schema is versioned independently of the software and of
# any detector/ruleset/model. See docs/architecture.md.
SCHEMA_VERSION = "1.0"


def __getattr__(name: str) -> object:  # pragma: no cover - thin lazy re-export
    # Lazy imports keep ``import genaidetect`` cheap and free of optional deps.
    if name in {"analyze_text", "analyze_bytes"}:
        from genaidetect.orchestrator import analyze_bytes, analyze_text

        return {"analyze_text": analyze_text, "analyze_bytes": analyze_bytes}[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
