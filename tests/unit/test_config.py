"""Configuration loading, priority and secret-redaction tests."""

from __future__ import annotations

import textwrap

from genaidetect.config import Settings, load_settings


def test_defaults_are_safe() -> None:
    settings = Settings()
    assert settings.server.bind == "127.0.0.1"  # local by default
    assert settings.server.retain_results is False
    assert settings.analysis.remote_adapters_enabled is False
    assert settings.c2pa.verify_trust is True
    assert settings.c2pa.fetch_remote_manifests is False
    assert settings.logging.log_hashes is False


def test_env_overrides_file(monkeypatch, tmp_path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        textwrap.dedent(
            """
            [server]
            port = 9001

            [analysis]
            remote_adapters_enabled = false
            """
        )
    )
    # Environment must win over the file (spec section 11 priority order).
    monkeypatch.setenv("GENAIDETECT_ANALYSIS__REMOTE_ADAPTERS_ENABLED", "true")
    settings = load_settings(config)
    assert settings.server.port == 9001  # from file
    assert settings.analysis.remote_adapters_enabled is True  # env overrode file


def test_public_dict_redacts_synthid_secrets() -> None:
    settings = Settings.model_validate(
        {
            "detectors": {
                "synthid_configurations": [
                    {
                        "key_id": "k1",
                        "key_ref": "env:SECRET_KEY_NAME",
                        "tokenizer": "some/tokenizer",
                    }
                ]
            }
        }
    )
    public = settings.public_dict()
    synthid = public["detectors"]["synthid_configurations"][0]
    # Only the non-secret key_id (and tokenizer) survive export.
    assert synthid == {"key_id": "k1", "tokenizer": "some/tokenizer"}
    assert "key_ref" not in synthid
    assert "SECRET_KEY_NAME" not in str(public)


def test_yaml_config_loads(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("server:\n  port: 7000\n")
    settings = load_settings(config)
    assert settings.server.port == 7000
