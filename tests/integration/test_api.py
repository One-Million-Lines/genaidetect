"""HTTP API integration tests (spec section 8): endpoints and status codes."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from genaidetect.api.app import create_app
from genaidetect.api.dependencies import get_settings
from genaidetect.config import Settings

PNG = bytes.fromhex("89504e470d0a1a0a") + b"\x00" * 32


def _client(settings: Settings | None = None) -> TestClient:
    app = create_app(settings or Settings())
    if settings is not None:
        app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app)


def test_health_live_no_external_calls() -> None:
    assert _client().get("/health/live").json()["status"] == "live"


def test_health_ready_reports_detectors() -> None:
    body = _client().get("/health/ready").json()
    assert body["status"] == "ready"
    assert "structural_text" in body["detectors"]


def test_analyze_text_ok() -> None:
    resp = _client().post("/v1/analyze/text", json={"text": "A normal sentence."})
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "no_supported_signal"
    assert body["schema_version"] == "1.0"


def test_analyze_text_unknown_policy_422() -> None:
    resp = _client().post("/v1/analyze/text", json={"text": "x", "policy": "nope"})
    assert resp.status_code == 422


def test_analyze_file_png_ok() -> None:
    resp = _client().post("/v1/analyze/file", files={"file": ("x.png", PNG, "image/png")})
    assert resp.status_code == 200
    assert resp.json()["input"]["media_type"] == "image/png"


def test_upload_too_large_413() -> None:
    settings = Settings()
    settings.server.max_upload_bytes = 16
    resp = _client(settings).post(
        "/v1/analyze/file", files={"file": ("big.png", PNG, "image/png")}
    )
    assert resp.status_code == 413


def test_empty_upload_400() -> None:
    files = {"file": ("empty.bin", b"", "application/octet-stream")}
    resp = _client().post("/v1/analyze/file", files=files)
    assert resp.status_code == 400


def test_capabilities_and_policies() -> None:
    client = _client()
    assert client.get("/v1/capabilities").status_code == 200
    policies = client.get("/v1/policies").json()["policies"]
    assert {p["id"] for p in policies} >= {"default", "strict"}


def test_analyses_404_when_retention_disabled() -> None:
    resp = _client().get("/v1/analyses/an_does_not_exist")
    assert resp.status_code == 404


def test_retention_roundtrip() -> None:
    settings = Settings()
    settings.server.retain_results = True
    client = _client(settings)
    analysis_id = client.post("/v1/analyze/text", json={"text": "retain me"}).json()[
        "analysis_id"
    ]
    resp = client.get(f"/v1/analyses/{analysis_id}")
    assert resp.status_code == 200
    assert resp.json()["analysis_id"] == analysis_id


def test_api_key_auth(monkeypatch) -> None:
    monkeypatch.setenv("GENAIDETECT_API_KEYS", "secret-key-1")
    settings = Settings()
    settings.server.require_api_key = True
    client = _client(settings)

    # Missing key -> 401
    assert client.post("/v1/analyze/text", json={"text": "x"}).status_code == 401
    # Wrong key -> 403
    assert (
        client.post(
            "/v1/analyze/text", json={"text": "x"}, headers={"X-API-Key": "wrong"}
        ).status_code
        == 403
    )
    # Correct key -> 200
    assert (
        client.post(
            "/v1/analyze/text", json={"text": "x"}, headers={"X-API-Key": "secret-key-1"}
        ).status_code
        == 200
    )


def test_openapi_is_3_1() -> None:
    schema = _client().get("/openapi.json").json()
    assert schema["openapi"].startswith("3.1")


@pytest.mark.parametrize("text", ["short", "a normal longer sentence for analysis"])
def test_analyze_text_completes_200_for_any_text(text: str) -> None:
    assert _client().post("/v1/analyze/text", json={"text": text}).status_code == 200
