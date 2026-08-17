"""FastAPI application factory (spec section 8).

Publishes an OpenAPI 3.1 document (FastAPI's default) at ``/openapi.json`` with
interactive docs at ``/docs``. A framework-independent core powers every route, so
the HTTP service can never disagree with the library or CLI.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from genaidetect import __version__
from genaidetect.api.dependencies import set_settings
from genaidetect.api.routes import health_router, router
from genaidetect.config import Settings
from genaidetect.errors import GenAIDetectError

_DESCRIPTION = (
    "Content provenance & synthetic-content signal analyzer.\n\n"
    "Reports verifiable evidence — trusted C2PA provenance, provider watermarks, "
    "attestations and optional forensic signals. It never asserts human authorship "
    "and has no `human_generated` decision."
)


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is not None:
        set_settings(settings)

    app = FastAPI(
        title="genaidetect API",
        version=__version__,
        description=_DESCRIPTION,
        license_info={"name": "Apache-2.0", "url": "https://www.apache.org/licenses/LICENSE-2.0"},
        openapi_tags=[
            {"name": "analysis", "description": "Analyze text and files."},
            {"name": "capabilities", "description": "Installed detectors and policies."},
            {"name": "health", "description": "Liveness and readiness probes."},
        ],
    )

    # Permissive CORS for the public read-only-ish API; tighten per deployment.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    @app.exception_handler(GenAIDetectError)
    async def _genaidetect_error_handler(
        _request: Request, exc: GenAIDetectError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.http_status,
            content={"error": {"code": exc.code, "message": str(exc)}},
        )

    app.include_router(router, prefix="/v1", tags=["analysis"])
    app.include_router(health_router, prefix="/health", tags=["health"])

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {
            "name": "genaidetect",
            "version": __version__,
            "docs": "/docs",
            "openapi": "/openapi.json",
        }

    return app


# Module-level app for `uvicorn genaidetect.api.app:app`.
app = create_app()
