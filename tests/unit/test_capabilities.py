"""Capabilities and provider-registry tests."""

from __future__ import annotations

from genaidetect.capabilities import PROVIDER_REGISTRY, build_capabilities


def test_capabilities_lists_builtin_detectors() -> None:
    caps = build_capabilities()
    ids = {d.id for d in caps.detectors}
    assert {"structural_text", "c2pa", "synthid_text"} <= ids
    provider_ids = {p.id for p in caps.providers}
    assert {"openai_verify", "google_detection", "anthropic_verify"} <= provider_ids


def test_capabilities_never_expose_secrets() -> None:
    caps = build_capabilities()
    dumped = caps.model_dump_json()
    assert "key_ref" not in dumped


def test_provider_registry_records_have_verified_dates() -> None:
    assert PROVIDER_REGISTRY
    for record in PROVIDER_REGISTRY:
        assert record.last_verified  # staleness must always be visible
        assert record.documentation_url.startswith("http")
        assert record.availability in {
            "public",
            "private_preview",
            "announced",
            "none",
        }


def test_policies_exposed() -> None:
    caps = build_capabilities()
    policy_ids = {p.id for p in caps.policies}
    assert {"default", "strict"} <= policy_ids


def test_structural_text_is_healthy() -> None:
    caps = build_capabilities()
    structural = next(d for d in caps.detectors if d.id == "structural_text")
    assert structural.health.status.value == "healthy"
