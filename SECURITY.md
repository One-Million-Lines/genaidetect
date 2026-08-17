# Security Policy

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** to open a private advisory.

If that is unavailable, open a minimal issue asking a maintainer to contact you
privately — without any exploit details.

We aim to acknowledge reports within **3 business days** and to provide a
remediation timeline after triage. Please give us a reasonable window to fix the
issue before public disclosure. We will credit reporters who wish to be credited.

## Scope

genaidetect processes untrusted input (text, files, and — when explicitly enabled
— remote provider calls). Security-relevant areas include:

- file parsing and MIME/type-confusion handling;
- size, dimension and resource limits;
- secret handling (watermark keys, API credentials must never leak);
- provider attribution honesty (no provider named without a trusted signer);
- SSRF via remote-manifest fetch or URL ingestion (off by default);
- temporary-file handling and filename sanitization.

See [`docs/threat-model.md`](docs/threat-model.md) for the full model, including
known residual risks (notably that native/CPU-bound detectors should be sandboxed
in bounded worker processes for hostile, internet-facing deployments).

## Supported versions

genaidetect is pre-1.0; security fixes land on the latest `main` and the most
recent release. Pin a version and watch releases for updates.

## Handling secrets

- Never commit secrets. Watermark keys and credentials are configured as
  **references** (env var / file path), never inline values.
- Results, logs and configuration exports expose only non-secret identifiers
  (e.g. `key_id`). If you find a code path that leaks key material or raw content,
  treat it as a security issue and report it privately.
