"""FastAPI dependencies: settings, orchestrator, optional auth and result store.

Kept deliberately small. Authentication is **off by default** (the localhost CLI
server needs none, spec 12.3); when enabled it checks an API key against hashed
values so raw keys are never stored in memory or logs.
"""

from __future__ import annotations

import hashlib
import os
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status

from genaidetect.config import Settings, load_settings
from genaidetect.models import AnalysisResult

_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def set_settings(settings: Settings) -> None:
    """Override the process settings (used by :func:`create_app` and tests)."""
    global _settings
    _settings = settings


def _allowed_key_hashes() -> set[str]:
    raw = os.environ.get("GENAIDETECT_API_KEYS", "")
    return {
        hashlib.sha256(key.strip().encode()).hexdigest()
        for key in raw.split(",")
        if key.strip()
    }


async def require_api_key(
    settings: Annotated[Settings, Depends(get_settings)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> None:
    """Enforce API-key auth when the deployment requires it (spec 12.3)."""
    if not settings.server.require_api_key:
        return
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="API key required."
        )
    digest = hashlib.sha256(x_api_key.encode()).hexdigest()
    if digest not in _allowed_key_hashes():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Invalid API key."
        )


class ResultStore:
    """Tiny in-memory result store, only used when result retention is enabled.

    Default stateless deployments never retain results (spec 8.1, 12.1).
    """

    def __init__(self, capacity: int = 1000) -> None:
        self._capacity = capacity
        self._items: dict[str, AnalysisResult] = {}
        self._order: list[str] = []

    def save(self, result: AnalysisResult) -> None:
        self._items[result.analysis_id] = result
        self._order.append(result.analysis_id)
        while len(self._order) > self._capacity:
            evicted = self._order.pop(0)
            self._items.pop(evicted, None)

    def get(self, analysis_id: str) -> AnalysisResult | None:
        return self._items.get(analysis_id)


_store = ResultStore()


def get_result_store() -> ResultStore:
    return _store
