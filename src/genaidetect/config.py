"""Layered configuration (spec section 11).

Resolution priority, highest first:

1. command-line flags (applied by the CLI/API layer on top of a loaded config);
2. environment variables (``GENAIDETECT_...``, nested with ``__``);
3. a YAML/TOML configuration file;
4. safe defaults defined here.

Secrets are **references**, never inline values (spec 11, 5.4). A watermark key is
loaded from an env var or secrets file named by ``key_ref``; the key material
itself never appears in configuration exports, results or logs.
"""

from __future__ import annotations

import os
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
    YamlConfigSettingsSource,
)

# Holds the config-file path for the duration of a ``load_settings`` call so the
# customised source ordering can pick it up (see ``settings_customise_sources``).
_CONFIG_FILE: ContextVar[Path | None] = ContextVar("_CONFIG_FILE", default=None)


class ServerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bind: str = "127.0.0.1"
    port: int = 8080
    max_upload_bytes: int = 100 * 1024 * 1024
    request_timeout_seconds: int = 30
    retain_results: bool = False
    require_api_key: bool = False


class AnalysisSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default_policy: str = "default"
    remote_adapters_enabled: bool = False
    raw_manifest_in_results: bool = False
    per_detector_timeout_s: float = 15.0
    max_text_codepoints: int = 2_000_000


class C2paSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verify_trust: bool = True
    trust_list: str = "official"
    fetch_remote_manifests: bool = False
    trust_anchors_path: str | None = None


class LoggingSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: str = "INFO"
    #: Content hashes can be sensitive correlation identifiers (spec 12.1).
    log_hashes: bool = False
    json_format: bool = True


class SynthidConfig(BaseModel):
    """A single customer-controlled SynthID Text configuration (spec 5.4)."""

    model_config = ConfigDict(extra="forbid")

    key_id: str
    #: Reference (env var name / secrets path) to the watermark key — never the key.
    key_ref: str
    tokenizer: str
    ngram_len: int = 5
    threshold: float = 0.5
    detector_type: str = "weighted_mean"


class DetectorSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    #: When set, only these detector ids may run (hardened deployments, spec 7.3).
    allowlist: list[str] | None = None
    disabled: list[str] = Field(default_factory=list)
    synthid_configurations: list[SynthidConfig] = Field(default_factory=list)


class Settings(BaseSettings):
    """Top-level settings object."""

    model_config = SettingsConfigDict(
        env_prefix="GENAIDETECT_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    server: ServerSettings = Field(default_factory=ServerSettings)
    analysis: AnalysisSettings = Field(default_factory=AnalysisSettings)
    c2pa: C2paSettings = Field(default_factory=C2paSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    detectors: DetectorSettings = Field(default_factory=DetectorSettings)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Source priority (highest first): init > env > dotenv > file > secrets.

        The configuration file is deliberately *below* environment variables, so
        env vars override file values (spec section 11).
        """
        sources: list[PydanticBaseSettingsSource] = [
            init_settings,
            env_settings,
            dotenv_settings,
        ]
        path = _CONFIG_FILE.get()
        if path is not None:
            if path.suffix == ".toml":
                sources.append(
                    TomlConfigSettingsSource(settings_cls, toml_file=path)
                )
            elif path.suffix in {".yaml", ".yml"}:
                sources.append(
                    YamlConfigSettingsSource(settings_cls, yaml_file=path)
                )
            else:
                raise RuntimeError(f"Unsupported config format: {path.suffix}")
        sources.append(file_secret_settings)
        return tuple(sources)

    def public_dict(self) -> dict[str, Any]:
        """Config safe to expose via ``/v1/capabilities`` — no secrets ever.

        SynthID configurations are reduced to their non-secret ``key_id`` and
        never expose ``key_ref`` targets or key material.
        """
        data = self.model_dump()
        synthid = data.get("detectors", {}).get("synthid_configurations", [])
        data["detectors"]["synthid_configurations"] = [
            {"key_id": item.get("key_id"), "tokenizer": item.get("tokenizer")}
            for item in synthid
        ]
        return data


def load_settings(config_path: str | os.PathLike[str] | None = None) -> Settings:
    """Load settings from an optional file, overlaid by environment variables.

    ``GENAIDETECT_CONFIG`` names a default config file when ``config_path`` is not
    given. Environment variables take priority over the file (spec section 11).
    """
    resolved = config_path or os.environ.get("GENAIDETECT_CONFIG")
    token = _CONFIG_FILE.set(Path(resolved) if resolved else None)
    try:
        return Settings()
    finally:
        _CONFIG_FILE.reset(token)
