"""HTTP API routes (spec section 8).

Endpoints are mounted under ``/v1`` (analysis, capabilities, policies) and ``/health``.
A completed ``no_supported_signal`` or ``inconclusive`` analysis is still HTTP 200;
HTTP errors are reserved for malformed requests, auth, size limits or a total
inability to start analysis (spec 8.2).
"""

from __future__ import annotations

import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel, Field

from genaidetect.api.dependencies import (
    ResultStore,
    get_result_store,
    get_settings,
    require_api_key,
)
from genaidetect.capabilities import Capabilities, build_capabilities_async
from genaidetect.config import Settings
from genaidetect.errors import GenAIDetectError
from genaidetect.models import AnalysisResult
from genaidetect.orchestrator import analyze_bytes_async, analyze_text_async
from genaidetect.policy import POLICIES

router = APIRouter()
health_router = APIRouter()


class TextAnalyzeRequest(BaseModel):
    text: str = Field(..., description="UTF-8 text to inspect.")
    detectors: list[str] | None = Field(default=None, description="Detector ids or null/auto.")
    policy: str | None = None
    include_details: bool = False


class PolicyInfo(BaseModel):
    id: str
    description: str


class PoliciesResponse(BaseModel):
    policies: list[PolicyInfo]


class HealthResponse(BaseModel):
    status: str
    detail: str | None = None


def _normalize_detectors(detectors: list[str] | None) -> list[str] | None:
    if not detectors:
        return None
    if len(detectors) == 1 and detectors[0].lower() == "auto":
        return None
    return detectors


def _maybe_retain(result: AnalysisResult, settings: Settings, store: ResultStore) -> None:
    if settings.server.retain_results:
        store.save(result)


@router.post(
    "/analyze/text",
    response_model=AnalysisResult,
    dependencies=[Depends(require_api_key)],
    summary="Analyze a UTF-8 text string.",
)
async def analyze_text_route(
    request: TextAnalyzeRequest,
    settings: Annotated[Settings, Depends(get_settings)],
    store: Annotated[ResultStore, Depends(get_result_store)],
) -> AnalysisResult:
    if request.policy and request.policy not in POLICIES:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown policy: {request.policy}",
        )
    try:
        result = await analyze_text_async(
            request.text,
            settings=settings,
            detectors=_normalize_detectors(request.detectors),
            policy=request.policy,
            include_details=request.include_details,
        )
    except GenAIDetectError as exc:
        raise HTTPException(status_code=exc.http_status, detail=str(exc)) from exc
    _maybe_retain(result, settings, store)
    return result


@router.post(
    "/analyze/file",
    response_model=AnalysisResult,
    dependencies=[Depends(require_api_key)],
    summary="Analyze an uploaded file.",
)
async def analyze_file_route(
    settings: Annotated[Settings, Depends(get_settings)],
    store: Annotated[ResultStore, Depends(get_result_store)],
    file: Annotated[UploadFile, File(...)],
    detectors: Annotated[str | None, Form()] = None,
    policy: Annotated[str | None, Form()] = None,
    include_details: Annotated[bool, Form()] = False,
    allow_remote: Annotated[bool, Form()] = False,
) -> AnalysisResult:
    if policy and policy not in POLICIES:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown policy: {policy}",
        )
    data = await _read_bounded(file, settings.server.max_upload_bytes)

    detector_list = _parse_detector_form(detectors)
    try:
        result = await analyze_bytes_async(
            data,
            settings=settings,
            declared_media_type=file.content_type,
            filename=file.filename,
            detectors=detector_list,
            policy=policy,
            include_details=include_details,
            allow_remote=allow_remote,
        )
    except GenAIDetectError as exc:
        raise HTTPException(status_code=exc.http_status, detail=str(exc)) from exc

    if _is_unsupported(result):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"No installed detector can inspect {result.input.media_type}.",
        )
    _maybe_retain(result, settings, store)
    return result


@router.get(
    "/analyses/{analysis_id}",
    response_model=AnalysisResult,
    dependencies=[Depends(require_api_key)],
    summary="Retrieve a retained analysis (only when retention is enabled).",
)
async def get_analysis_route(
    analysis_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    store: Annotated[ResultStore, Depends(get_result_store)],
) -> AnalysisResult:
    if not settings.server.retain_results:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Result retention is disabled on this deployment.",
        )
    result = store.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")
    return result


@router.get("/capabilities", response_model=Capabilities, summary="Installed capabilities.")
async def capabilities_route(
    settings: Annotated[Settings, Depends(get_settings)],
) -> Capabilities:
    return await build_capabilities_async(settings)


@router.get("/policies", response_model=PoliciesResponse, summary="Available decision policies.")
async def policies_route() -> PoliciesResponse:
    return PoliciesResponse(
        policies=[PolicyInfo(id=p.id, description=p.description) for p in POLICIES.values()]
    )


@health_router.get("/live", response_model=HealthResponse, summary="Liveness probe.")
async def health_live() -> HealthResponse:
    # Must not call external providers.
    return HealthResponse(status="live")


@health_router.get("/ready", summary="Readiness probe (degraded optional adapters are OK).")
async def health_ready(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    caps = await build_capabilities_async(settings)
    core_ok = any(
        d.id == "structural_text" and d.health.status.value == "healthy"
        for d in caps.detectors
    )
    return {
        "status": "ready" if core_ok else "degraded",
        "detectors": {d.id: d.health.status.value for d in caps.detectors},
        "providers": {p.id: p.health.status.value for p in caps.providers},
    }


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


async def _read_bounded(file: UploadFile, limit: int) -> bytes:
    """Read an upload up to ``limit`` bytes, returning 413 if it is exceeded."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds {limit} bytes.",
            )
        chunks.append(chunk)
    if total == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Empty upload."
        )
    return b"".join(chunks)


def _parse_detector_form(value: str | None) -> list[str] | None:
    if not value or value.strip().lower() == "auto":
        return None
    stripped = value.strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=422,
                detail="detectors must be 'auto' or a JSON array of ids.",
            ) from exc
        if not isinstance(parsed, list):
            raise HTTPException(
                status_code=422,
                detail="detectors must be a JSON array.",
            )
        return [str(item) for item in parsed]
    return [part.strip() for part in stripped.split(",") if part.strip()]


def _is_unsupported(result: AnalysisResult) -> bool:
    """True when nothing could inspect the input: unknown type, no checks ran."""
    return (
        result.input.modality.value == "unknown"
        and not result.signals
        and len(result.checks) == 0
    )
