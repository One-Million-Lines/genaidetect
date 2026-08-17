# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project's three
version layers (software, result schema, detector/ruleset) are versioned
independently — see [`docs/architecture.md`](docs/architecture.md).

## [Unreleased]

## [0.1.0] — 2026-08-17

Initial Phase 1 (trustworthy local MVP) release.

### Added
- Canonical, versioned result schema (`SCHEMA_VERSION = 1.0`) with evidence
  classes, decision vocabulary and per-signal calibration — **no
  `human_generated` decision**.
- Pure, unit-tested decision policy with evidence precedence and conflict
  handling; `default` and `strict` policies.
- Orchestrator: SHA-256 digest, byte-signature MIME detection, size limits,
  concurrent detectors with per-detector deadlines, secure temp-file handling,
  filename sanitization.
- Built-in detectors:
  - `structural_text` — invisible-Unicode / structural markers (informational).
  - `c2pa` — Content Credentials validation via the optional `[c2pa]` extra, with
    graceful degradation and full conformance-state interpretation.
  - `synthid_text` — customer-controlled SynthID Text scaffold (opt-in `[synthid]`
    extra) with strict key redaction.
- Remote provider adapter placeholders (`openai_verify`, `google_detection`,
  `anthropic_verify`), disabled unless configured and permitted.
- Machine-readable provider capability registry with `last_verified` dates.
- CLI (`genaidetect`): `analyze text/file/batch`, `c2pa inspect`, `capabilities`,
  `detectors list`, `doctor`, `serve`, with `--fail-on`/`--strict` exit codes.
- FastAPI service (optional `[server]` extra) exposing `/v1` analysis,
  capabilities, policies and health endpoints, with OpenAPI 3.1.
- Layered configuration (flags > env > file > defaults); secrets are references.
- JSON Schemas exported under `schemas/`; 128 unit/integration/conformance tests;
  `ruff` + `mypy --strict` clean.

### Security
- Local-by-default analysis; no content retention or logging by default.
- Provider identity asserted only from a trusted C2PA signer, never a free-form
  string.

[Unreleased]: https://github.com/oml-projects/genaidetect/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/oml-projects/genaidetect/releases/tag/v0.1.0
