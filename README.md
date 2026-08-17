<div align="center">

# genaidetect

**An open-source content provenance & synthetic-content signal analyzer.**

*Report what can be demonstrated — never turn missing evidence into proof of human authorship.*

[![CI](https://github.com/oml-projects/genaidetect/actions/workflows/ci.yml/badge.svg)](https://github.com/oml-projects/genaidetect/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

</div>

---

`genaidetect` accepts text or files and reports **verifiable evidence** about their
origin: cryptographically-verified C2PA provenance, provider watermarks (e.g.
SynthID), provider attestations, and optional probabilistic forensic signals.

It is **not** a universal "AI or human?" oracle. It carefully distinguishes:

| What it *can* say | What it will **never** say |
|---|---|
| "A trusted provider signed this asset as generated." | "A human wrote this." |
| "A compatible watermark was detected." | "This is definitely AI." |
| "A forensic model found probabilistic evidence, with these limitations." | "No watermark, therefore human." |
| "No supported signal was found; origin remains unknown." | Author identity, guilt, plagiarism or intent. |

There is deliberately **no `human_generated` decision** anywhere in the engine.

## Why another detector?

Most "AI detectors" collapse everything into a single fabricated percentage.
`genaidetect` instead models *distinct classes of evidence* with independent
confidence, precedence and calibration — a design aligned with
[NIST AI 100-4](https://www.nist.gov/publications/reducing-risks-posed-synthetic-content-overview-technical-approaches-digital-content),
which treats provenance, watermarking and content-based detection as
**complementary**, not interchangeable.

## Install

```bash
pip install genaidetect                 # core library + CLI
pip install "genaidetect[c2pa]"         # + C2PA / Content Credentials validation
pip install "genaidetect[server]"       # + FastAPI HTTP service
pip install "genaidetect[synthid]"      # + customer-controlled SynthID Text detection
pip install "genaidetect[service]"      # server + providers + c2pa + yaml
```

Requires Python 3.11–3.13.

## Quick start

### CLI

```bash
genaidetect analyze text "The quick brown fox."
genaidetect analyze file suspicious.png
echo "some content" | genaidetect analyze text --stdin
genaidetect c2pa inspect image.png
genaidetect capabilities
genaidetect doctor
```

Use it in CI with `--fail-on`:

```bash
genaidetect analyze file build/output.png --fail-on verified   # exit 2 if verified-generated
```

### Python library

```python
import genaidetect

result = genaidetect.analyze_text("Content to inspect")
print(result.decision)          # e.g. Decision.NO_SUPPORTED_SIGNAL
print(result.confidence_label)  # e.g. ConfidenceLabel.NOT_APPLICABLE
for signal in result.signals:
    print(signal.evidence_class, signal.status, signal.strength)
```

### HTTP API

```bash
genaidetect serve --host 127.0.0.1 --port 8080
curl -s localhost:8080/v1/analyze/text -H 'content-type: application/json' \
     -d '{"text": "Content to inspect"}' | jq
```

OpenAPI 3.1 is served at `/openapi.json`; interactive docs at `/docs`.

## The evidence & decision model

Every signal belongs to one **evidence class** (`signed_provenance`,
`embedded_watermark`, `provider_attestation`, `forensic_classifier`,
`structural_marker`) and the engine emits exactly one top-level **decision**:

`verified_provider_generated` · `watermark_detected` · `likely_synthetic` ·
`verified_provenance` · `invalid_provenance` · `conflicting_signals` ·
`no_supported_signal` · `inconclusive`

Stronger evidence always wins; a weak signal never silently overrides a strong
one. When strong signals disagree the result is `conflicting_signals`, and both
signals are preserved. See [`docs/interpretation.md`](docs/interpretation.md).

## What ships today (Phase 1 MVP)

| Capability | Status |
|---|---|
| Canonical result schema + decision policy | ✅ Stable, fully unit-tested |
| Structural text inspection (invisible Unicode, etc.) | ✅ Informational signals only |
| C2PA / Content Credentials validation | ✅ via `[c2pa]` extra (graceful degradation without it) |
| Secure MIME sniffing, size limits, temp-file handling | ✅ |
| CLI (`analyze`, `c2pa`, `capabilities`, `doctor`, `serve`) | ✅ |
| FastAPI service + OpenAPI 3.1 | ✅ via `[server]` extra |
| Customer-controlled SynthID Text | 🧩 optional `[synthid]` extra (opt-in, keyed) |
| OpenAI / Google / Anthropic provider adapters | 🔌 disabled-by-default placeholders |
| Forensic image/audio/video classifiers | 🔬 plugin protocol ready; no bundled model in v1 |

Structural markers such as invisible Unicode are **informational only** and are
never treated as proof of AI generation.

## Privacy & security posture

* Analyzes **locally by default**; no uploaded content retained or logged.
* Remote provider adapters are **off unless both the deployment and the request
  allow it**.
* Watermark keys are loaded from a secrets reference and never appear in results,
  logs or config exports — only a non-secret `key_id` is shown.
* Uploads are treated as hostile: byte-signature validation, size caps,
  restrictive temp dirs, and filenames are never used as paths.

See [`SECURITY.md`](SECURITY.md) and [`docs/threat-model.md`](docs/threat-model.md).

## Cloud & hosted API

A hosted API (managed provider adapters, higher limits, no infra to run) is on
the roadmap — see [`website/`](website/) for the landing page. The engine in this
repository is and remains fully open source under Apache-2.0.

## Contributing

We welcome detectors, provider adapters and fixtures. Start with
[`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`docs/detector-authoring.md`](docs/detector-authoring.md). All contributions use
a Developer Certificate of Origin sign-off.

## License

Apache-2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). `genaidetect`
integrates with C2PA/CAI and Google DeepMind SynthID components under their own
licenses; no provider endorsement is implied.
