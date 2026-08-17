# Threat model

genaidetect treats all input as hostile and is explicit about what it can and
cannot withstand. This complements the specification's sections 12 and 13.

## Assets to protect

- The integrity of a verdict (no false "verified" claims).
- User content confidentiality (analyze locally, retain nothing by default).
- Secrets — watermark keys and credentials must never leak.
- The host — malicious files must not achieve code execution or resource
  exhaustion.

## Adversary capabilities we account for

Detection-evasion and spoofing (results must stay honest):

- metadata stripping and re-encoding;
- screenshots and screen recordings;
- crop, resize, compression, filters, added noise;
- partial copying / splicing; a human editing AI output; an AI proofreading human
  output; paraphrasing and translation;
- short or highly-constrained text;
- **forged unsigned metadata** claiming a provider → never trusted without a valid
  signature, content binding and trust chain;
- **replayed / copied manifests** with an invalid content binding → detected as
  tampering (`invalid_provenance`);
- **untrusted but cryptographically valid** certificates → reported as
  valid-untrusted, never attributed to a provider;
- deliberate watermark-removal attacks → we do not claim robustness.

Host attacks (must fail safe):

- malicious files targeting parsers/codecs;
- decompression bombs and oversized inputs;
- filename path traversal / type confusion;
- SSRF via remote-manifest or URL fetch.

## Controls in this codebase

| Threat | Control | Where |
|---|---|---|
| Type confusion | Media type is sniffed from bytes; a declared type never overrides it. | `mime.detect_media_type` |
| Path traversal | Filenames are regex-sanitized to a pathless hint, never used as a path. | `orchestrator._sanitize_filename` |
| Oversized input | `max_upload_bytes` / `max_text_codepoints` enforced before analysis; HTTP 413. | `orchestrator`, `api/routes` |
| Hostile file on disk | Written to a per-analysis temp dir with a 0600 file, deleted afterwards. | `orchestrator._write_secure_temp` |
| Spoofed provider | Provider named only from a **trusted** C2PA signer, never a string. | `detectors/c2pa` |
| Tampered asset | Content-binding failure → `invalid_provenance` / tampering. | `detectors/c2pa` |
| Secret leakage | Keys loaded from a reference; only `key_id` ever appears in output. | `detectors/synthid_text`, `config.public_dict` |
| SSRF | Remote manifest fetch and URL ingestion are **off by default**. | `config`, `providers` |
| Untrusted content egress | Remote adapters require both deployment + request opt-in. | `providers/base` |
| One bad plugin | Detector import errors captured; runtime errors isolated as `error` checks. | `detector_registry`, `orchestrator` |

## Known limitations / residual risk

- **CPU-bound native detectors** (e.g. C2PA/codecs) currently run in the event
  loop; the wall-clock deadline is enforced but a truly hostile native parser
  should be sandboxed in a bounded worker process (spec 12.2). This is the primary
  hardening item for production, internet-facing deployments.
- Archive extraction is intentionally **not** performed in v1.
- Forensic classifiers are probabilistic and must ship calibration + a model card;
  none are bundled by default.

## Reporting a vulnerability

See [`SECURITY.md`](../SECURITY.md). Please do not open a public issue for security
reports.
