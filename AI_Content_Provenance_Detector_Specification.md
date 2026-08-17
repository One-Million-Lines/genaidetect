# AI Content Provenance Detector

## Product and Technical Specification

**Working package name:** `aiprov`  
**Status:** Proposed v1 specification  
**Primary implementation:** Python 3.11+  
**Interfaces:** Python library, CLI, HTTP API  
**Future interfaces:** TypeScript/Node.js client SDK and, if justified, native Node.js detector runtime  
**Research cut-off:** 17 August 2026

---

## 1. Executive decision

Build the detection engine in Python first and publish a language-neutral OpenAPI contract. Generate a TypeScript/Node.js SDK from that contract as part of the initial release.

Both Python and Node.js can validate C2PA Content Credentials. The Content Authenticity Initiative maintains Python and JavaScript/Node bindings backed by its Rust implementation. Python is nevertheless the stronger first implementation because the available text-watermarking and machine-learning ecosystem—Google DeepMind's SynthID Text reference code, Hugging Face Transformers, PyTorch, JAX and most forensic research implementations—is Python-first. The current Node.js C2PA libraries are usable, but their APIs have also been evolving and some earlier packages have been deprecated or replaced.

The recommended architecture is therefore:

1. One canonical Python detection engine.
2. A Python package, CLI and FastAPI service using exactly the same core.
3. A generated TypeScript SDK that calls the HTTP API.
4. A stable detector-plugin protocol and language-neutral result schema.
5. Optional future extraction of low-level portable components into Rust, exposed to Python and Node.js, if local Node detection becomes a real requirement.

This prevents two independent engines from producing different verdicts.

## 2. Product definition

`aiprov` is an open-source content provenance and synthetic-content signal analyzer. It accepts text or files and reports verifiable evidence, provider-specific watermarks, provenance metadata and optional probabilistic forensic signals.

It is **not** a universal oracle that determines whether a human or AI authored arbitrary content. The product must distinguish:

- cryptographically verified provenance;
- detected provider or customer watermarks;
- probabilistic forensic classification;
- absence of supported evidence.

The primary design principle is: **report what can be demonstrated, never turn missing evidence into proof of human authorship.**

### 2.1 Primary users

- Developers integrating provenance checks into applications.
- Publishers and content platforms labeling synthetic media.
- Newsrooms and verification teams.
- Compliance and trust-and-safety teams.
- Organizations watermarking output from models they operate.
- Researchers evaluating watermark robustness.

### 2.2 Core use cases

1. Verify whether a file contains a valid and trusted C2PA manifest.
2. Identify whether supported media carries a provider watermark.
3. Detect a customer-controlled SynthID Text watermark when the matching configuration is available.
4. Normalize results from OpenAI, Google, Anthropic and future provider verification interfaces.
5. Add optional forensic classifiers as secondary signals.
6. Produce a machine-readable evidence report through Python, CLI or HTTP.
7. Explain limitations and reasons for every result.

### 2.3 Explicit non-goals

The project must not claim to determine:

- the human identity of an author or creator;
- whether content is true, lawful, original or plagiarized;
- whether AI was used when all detectable evidence has been removed;
- whether a document's ideas came from a human merely because Claude or another model processed it;
- that content is human-created because no watermark was detected;
- exact model attribution from writing style alone;
- disciplinary, employment, academic or legal guilt.

## 3. Current provider landscape

### 3.1 Anthropic Claude

Anthropic states that supported Claude models launched on or after 2 August 2026 apply an imperceptible watermark at model level to generated text. Coverage is intended across Claude products, the Claude API and cloud partners. Supported generated files may also receive signed C2PA provenance metadata.

Important limitations:

- A mark means the content may have been **processed** by Claude; Claude need not be its original author.
- Heavy editing, paraphrasing, translation or mixing can make the text mark undetectable.
- Very short passages may not contain enough signal.
- File metadata can be stripped.
- Anthropic has promised third-party detection support, but its technical detection mechanism is not yet publicly documented.

**Implementation consequence:** ship an Anthropic adapter placeholder and capability descriptor, but do not claim Claude-text detection until Anthropic publishes a supported detector or specification.

Source: [How Claude marks AI-generated content](https://support.claude.com/en/articles/16266773-how-claude-marks-ai-generated-content).

### 3.2 Google Gemini and SynthID

Google's SynthID Text alters token sampling probabilities during generation, leaving a statistical pattern detectable with the matching configuration. Google documents its use for text generated in Gemini's app and web experience. Google has also open-sourced a reference implementation and supports production watermark insertion through Hugging Face Transformers.

The open-source implementation allows an operator to watermark and detect output from models under its control. It does **not** automatically reveal or detect Google's private production watermark: detection depends on a matching tokenizer, algorithm configuration and keys.

SynthID Text works best on longer and varied responses. Detection weakens with extensive rewriting or translation and is less effective on short, factual or highly constrained output.

Google also provides or is introducing:

- SynthID watermarks for supported generated images, audio and video;
- consumer verification in Gemini for supported media;
- an AI Content Detection API for images in private preview, based on pixel artifacts and related forensic signals rather than C2PA;
- C2PA support in parts of its media ecosystem.

Google's image-detection API is probabilistic, currently excludes C2PA verification and explicitly must not be the sole basis for sanctions or critical decisions.

Sources: [SynthID overview](https://deepmind.google/models/synthid/), [SynthID Text repository](https://github.com/google-deepmind/synthid-text), [Nature paper](https://www.nature.com/articles/s41586-024-08025-4), and [Google AI Content Detection API](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/ai-content-detection).

### 3.3 OpenAI

OpenAI currently documents the following provenance signals:

- supported images: C2PA metadata plus SynthID;
- supported audio: SynthID;
- text: planned, but not currently documented as supported.

OpenAI Verify and its verification API can inspect supported image and audio content for OpenAI provenance signals. They are provider-specific and do not detect arbitrary third-party AI content.

OpenAI retired its earlier general AI-text classifier because of low accuracy. Its published evaluation reported only 26% true positives at a 9% false-positive rate on its challenge set, with worse reliability for short text, non-English text and code.

**Implementation consequence:** support OpenAI verification as an optional remote adapter for image/audio only. Text must remain unsupported until OpenAI publishes a text provenance interface.

Sources: [OpenAI provenance signals](https://help.openai.com/en/articles/8912793-provenance-signals-content-credentials-synthid-in-openai-generated-content), [OpenAI Verify](https://openai.com/research/verify/), and [retired text classifier](https://openai.com/index/new-ai-classifier-for-indicating-ai-written-text/).

### 3.4 C2PA

C2PA is an open provenance standard, not an AI classifier. A manifest contains signed claims and assertions tied to an asset. Validation can establish that a manifest is well formed, cryptographically valid and signed by a trusted credential. It can record creation and editing history, including digital-source-type assertions associated with generative AI.

The engine must differentiate:

- manifest absent;
- manifest present but malformed;
- signature valid but signer untrusted;
- signature and chain valid against a configured trust list;
- content binding invalid or asset modified;
- trusted manifest whose claims indicate generated or edited content;
- trusted manifest that provides provenance but makes no AI-generation claim.

Never trust a plain `claim_generator` string without validating its signature, content binding and trust chain.

Sources: [C2PA specification](https://spec.c2pa.org/specifications/specifications/2.4/specs/ContentCredentials.html), [C2PA Trust List and conformance program](https://c2pa.org/conformance/), [c2pa-python](https://github.com/contentauth/c2pa-python), and [c2pa-js](https://github.com/contentauth/c2pa-js).

## 4. Evidence model

### 4.1 Evidence classes

Every detector result must belong to one of these classes:

| Class | Meaning | Examples |
|---|---|---|
| `signed_provenance` | Cryptographically validated claim bound to the asset | Trusted C2PA manifest |
| `embedded_watermark` | Statistical or signal watermark detected with a compatible detector | SynthID, future Claude mark |
| `provider_attestation` | Provider verification service reports its signal | OpenAI Verify API |
| `forensic_classifier` | Probabilistic inference from content features | Image artifact classifier |
| `structural_marker` | Non-cryptographic marker or suspicious structure | Invisible Unicode, declared generator metadata |

Structural markers are informational only. Invisible Unicode or unusual whitespace must never be treated as proof of AI generation.

### 4.2 Decision vocabulary

The top-level `decision` must be one of:

- `verified_provider_generated`: trusted, content-bound provenance explicitly indicates generative AI.
- `watermark_detected`: a supported watermark or provider attestation was positively detected.
- `likely_synthetic`: one or more calibrated forensic classifiers cross the configured policy threshold, with no contradictory stronger evidence.
- `verified_provenance`: provenance is trusted, but it does not prove AI generation.
- `invalid_provenance`: provenance exists but validation or content binding failed.
- `conflicting_signals`: strong signals disagree.
- `no_supported_signal`: checks completed but no supported positive evidence was found.
- `inconclusive`: analysis could not support a decision, including insufficient length, unsupported format, detector failure or insufficient calibration.

There must be no `human_generated` decision.

### 4.3 Evidence precedence

Default policy order:

1. Trusted, content-bound signed provenance.
2. Provider-issued watermark or provider attestation.
3. Locally controlled keyed watermark.
4. Calibrated forensic classifiers.
5. Structural or descriptive metadata.

A lower-level signal must not silently override stronger evidence. When a trusted camera-origin credential conflicts with a strong synthetic classifier, return `conflicting_signals`, preserve both signals and explain the conflict.

### 4.4 Confidence rules

Do not combine unrelated scores into a single universal “AI probability.” A C2PA signature state, a watermark p-value and an image-classifier probability are not mathematically interchangeable.

Each signal must expose its own:

- raw score, when available;
- normalized confidence, when calibrated;
- threshold;
- calibration version and evaluation population;
- false-positive target or known operating point;
- minimum input requirements;
- detector and model version.

The top-level result may expose `confidence_label` (`high`, `medium`, `low`, `not_applicable`) derived by policy, but not a fabricated percentage.

## 5. Functional requirements

### 5.1 Input types

The engine must accept:

- UTF-8 text passed directly, through stdin or in a text file;
- image, audio, video and document files supported by installed detectors;
- raw byte streams with an explicit or sniffed media type;
- optional batch input through newline-delimited JSON.

Remote URL ingestion must be disabled by default because of SSRF, privacy and unbounded-download risks. If later enabled, it must use an allowlist-aware fetch service with DNS/IP validation, redirect limits, size limits and timeouts.

### 5.2 Content inspection

The orchestrator must:

1. Compute a SHA-256 content digest.
2. Determine actual media type from bytes, not filename alone.
3. Enforce configured size and duration limits.
4. Select compatible detectors from the capability registry.
5. Run independent safe detectors concurrently where possible.
6. Apply per-detector deadlines and cancellation.
7. Normalize results into the common evidence schema.
8. Apply the configured decision policy.
9. Return limitations, skipped checks and exact detector versions.

### 5.3 C2PA detector

The C2PA detector must:

- use the official CAI Python binding backed by `c2pa-rs`;
- validate manifest structure, asset binding, claim signature and timestamps;
- validate credential trust against the configured official C2PA Trust List;
- distinguish valid from trusted manifests;
- extract active manifest and ingredient history;
- map standard digital-source-type assertions without inventing provider identity;
- expose relevant actions such as created, edited, cropped or transcoded;
- identify whether remote manifests or soft bindings were used;
- default to no arbitrary outbound retrieval;
- sanitize all extracted strings before logging or rendering;
- retain raw manifest JSON only when explicitly requested.

### 5.4 SynthID Text detector

Two modes are required:

#### Customer-controlled detection

For content generated through a pipeline configured by the customer, the detector must support the same:

- tokenizer and model family;
- `ngram_len`;
- watermark keys;
- sampling-table settings;
- top-k, temperature and relevant generation configuration;
- detector type and threshold.

Keys must be loaded from a secrets provider or environment reference and must never appear in API results, logs or configuration exports. Results expose only a non-secret `key_id`.

The initial implementation should wrap Google DeepMind's reference detector or the corresponding Hugging Face implementation behind an optional dependency extra. It must support weighted-mean detection first. A trained Bayesian detector can be added when independently generated, representative training and test sets exist for each key/configuration.

#### Provider-controlled detection

Gemini production, Claude and other provider watermarks must be treated as unavailable unless the provider offers a public detector/API or grants the required key/configuration. The engine must not guess provider marks using unrelated public keys.

### 5.5 Provider adapters

Each remote provider adapter must be optional and disabled unless configured. It must declare:

- supported modalities and formats;
- whether content leaves the deployment;
- required credentials and account access;
- maximum sizes;
- rate limits;
- detector coverage and known limitations;
- service and detector version when returned;
- data-retention statement known from provider documentation.

Initial adapters:

| Adapter | Initial state |
|---|---|
| OpenAI image/audio verification | Implement when API access and stable endpoint documentation are available |
| Google AI Content Detection API | Optional private-preview image adapter |
| Google SynthID media verification | Capability placeholder unless a supported programmatic interface is available |
| Anthropic text/file verification | Capability placeholder pending technical documentation |

The project must not automate consumer web verification pages or scrape their results.

### 5.6 Forensic classifiers

Forensic classifiers are optional plugins and disabled by default in the minimal build.

Every classifier plugin must ship a model card specifying:

- task and modalities;
- training-data sources and licenses;
- evaluated generators, transformations and languages;
- threshold selection methodology;
- TPR at fixed FPR values;
- AUROC, precision/recall and calibration error;
- known demographic, linguistic and domain limitations;
- susceptibility to resizing, compression, paraphrasing and adversarial changes;
- model checksum and version.

Generic text-style detection should remain experimental. It must never emit `verified_provider_generated` or `watermark_detected`.

### 5.7 Mixed and transformed content

The result schema must support segments or regions because content can be partially generated:

- text spans, if a detector supports localization;
- image heatmaps or bounding regions;
- audio/video time ranges;
- document pages;
- C2PA ingredient chains.

Version 1 may return only whole-content signals, but the schema must allow regions without breaking compatibility.

## 6. Canonical result schema

Example:

```json
{
  "schema_version": "1.0",
  "analysis_id": "an_01J...",
  "created_at": "2026-08-17T10:00:00Z",
  "input": {
    "media_type": "image/png",
    "size_bytes": 348221,
    "sha256": "...",
    "text_statistics": null
  },
  "decision": "verified_provider_generated",
  "confidence_label": "high",
  "provider": {
    "id": "openai",
    "display_name": "OpenAI",
    "attribution_basis": "trusted_c2pa_signer"
  },
  "signals": [
    {
      "id": "sig_01J...",
      "evidence_class": "signed_provenance",
      "supports": "synthetic_generation",
      "detector": {
        "id": "c2pa",
        "version": "0.x",
        "ruleset_version": "2026-08-17"
      },
      "status": "detected",
      "strength": "verified",
      "score": null,
      "threshold": null,
      "details": {
        "manifest_state": "trusted",
        "content_binding": "valid",
        "signature": "valid",
        "trust_chain": "trusted",
        "digital_source_type": "trainedAlgorithmicMedia"
      },
      "limitations": []
    }
  ],
  "checks": [
    {
      "detector_id": "openai_verify",
      "status": "skipped",
      "reason": "provider_adapter_not_configured"
    }
  ],
  "limitations": [
    "This result does not establish factual accuracy, ownership, intent, or authorship identity."
  ],
  "timing_ms": 184
}
```

### 6.1 Text input statistics

Text results should report:

- Unicode code-point count;
- byte length;
- whitespace-normalized length;
- language estimate, if enabled;
- tokenizer-specific token count per executed watermark detector;
- whether the text was too short for each detector;
- whether normalization was performed.

Watermark detection must run against the original text. Normalized variants may be additional explicit checks; they must not silently replace the original.

### 6.2 Required error semantics

Detector failures belong in `checks`; they are not automatically HTTP failures. For example, a remote provider timeout may coexist with a successful C2PA result.

HTTP errors are reserved for invalid requests, authorization failures, size limits or complete inability to start analysis.

## 7. Python architecture

### 7.1 Package layout

```text
aiprov/
  pyproject.toml
  README.md
  LICENSE
  NOTICE
  src/aiprov/
    __init__.py
    models.py
    policy.py
    orchestrator.py
    capabilities.py
    config.py
    errors.py
    hashing.py
    mime.py
    detectors/
      base.py
      c2pa.py
      structural_text.py
      synthid_text.py
      classifiers/
    providers/
      base.py
      openai_verify.py
      google_detection.py
      anthropic_verify.py
    api/
      app.py
      routes.py
      dependencies.py
    cli/
      main.py
  tests/
    unit/
    integration/
    conformance/
    fixtures/
  schemas/
    result.schema.json
    detector-manifest.schema.json
  docs/
    architecture.md
    detector-authoring.md
    interpretation.md
    threat-model.md
```

### 7.2 Recommended dependencies

Core:

- `pydantic` for schemas and validation;
- `typer` for CLI;
- `fastapi` and `uvicorn` for HTTP;
- `python-multipart` for uploads;
- `httpx` for optional provider adapters;
- `structlog` or standard structured logging;
- `c2pa-python` as the official provenance binding;
- a maintained byte-signature/MIME detector.

Optional `synthid` extra:

- `transformers`;
- `torch`;
- Google DeepMind's SynthID Text package/reference components;
- `jax` only where required by the selected detector implementation.

Optional media-forensics extras should isolate large ML dependencies from the default installation.

### 7.3 Detector interface

```python
from typing import Protocol

class Detector(Protocol):
    manifest: DetectorManifest

    async def analyze(self, content: ContentInput, context: AnalysisContext) -> list[Signal]: ...

    async def health(self) -> DetectorHealth: ...
```

`DetectorManifest` must include identity, semantic version, supported MIME types/modalities, evidence class, local/remote execution, minimum content requirements, configuration schema, privacy behavior and declared calibration metadata.

Third-party Python detectors should be discovered through package entry points under `aiprov.detectors`, with an allowlist option for hardened deployments.

### 7.4 Orchestration

The orchestrator must:

- use immutable input objects;
- pass bytes by reference or temporary file rather than copying large assets;
- run CPU-heavy/native analyzers in bounded worker processes;
- run network adapters asynchronously;
- enforce independent time and memory budgets;
- retain deterministic signal ordering;
- include all selected detector versions in the output;
- make policy evaluation a pure, unit-testable function.

## 8. HTTP API specification

Base path: `/v1`.

### 8.1 Endpoints

#### `POST /v1/analyze/text`

Request:

```json
{
  "text": "Content to inspect",
  "detectors": ["auto"],
  "policy": "default",
  "include_details": false
}
```

Returns `200` with an analysis result.

#### `POST /v1/analyze/file`

Multipart fields:

- `file`: required binary asset;
- `detectors`: optional JSON array or `auto`;
- `policy`: optional policy ID;
- `include_details`: optional boolean;
- `allow_remote`: optional boolean, default false unless server policy permits it.

#### `POST /v1/analyze/batch`

Accept NDJSON or a bounded multipart batch. Small items may be processed synchronously. Large video/audio or large batches should return `202` and a job resource.

#### `GET /v1/analyses/{analysis_id}`

Return a retained analysis only when result retention is enabled. Default stateless deployments may disable this endpoint.

#### `GET /v1/capabilities`

Return installed detectors, supported formats, whether they are configured, local/remote status, model versions and operational health. Do not expose secrets or watermark configurations.

#### `GET /v1/policies`

Return available decision policies and human-readable descriptions.

#### `GET /health/live` and `GET /health/ready`

Liveness must not call external providers. Readiness may report degraded optional adapters without failing the whole service.

### 8.2 HTTP status codes

- `200`: analysis completed;
- `202`: asynchronous analysis accepted;
- `400`: malformed request;
- `401`/`403`: authentication or policy denial;
- `413`: size limit exceeded;
- `415`: unsupported media type when no detector can inspect it;
- `422`: valid transport but invalid analysis options;
- `429`: rate limit;
- `503`: no requested detector is operational.

A completed `no_supported_signal` or `inconclusive` result is still HTTP `200`.

### 8.3 API compatibility

- Publish OpenAPI 3.1.
- Version the URL for breaking HTTP changes.
- Version the result schema independently.
- Additive detector details do not require a new major API version.
- Unknown enum values must be tolerated by generated clients.
- Support an `Idempotency-Key` header for asynchronous jobs.

## 9. CLI specification

Executable: `aiprov`.

```text
aiprov analyze text "..."
aiprov analyze text --stdin
aiprov analyze file image.png
aiprov analyze batch inputs.ndjson --output results.ndjson
aiprov c2pa inspect image.png
aiprov capabilities
aiprov detectors list
aiprov doctor
aiprov serve --host 127.0.0.1 --port 8080
```

Common flags:

- `--format json|pretty|ndjson`;
- `--detector ID`, repeatable;
- `--policy ID`;
- `--local-only`;
- `--allow-remote`;
- `--timeout SECONDS`;
- `--include-details`;
- `--fail-on verified|watermark|likely|never` for CI use.

Exit codes:

- `0`: analysis completed, regardless of decision;
- `1`: operational or input failure;
- `2`: configured `--fail-on` condition matched;
- `3`: partial detector failure when strict mode is enabled.

Human output must use language such as “no supported signal detected,” never “human-written.”

## 10. Node.js strategy

### 10.1 Version 1

Publish `@aiprov/client`, generated from the OpenAPI contract and then lightly wrapped for ergonomic:

- typed text and file analysis;
- browser and Node upload helpers;
- async-job polling;
- capability discovery;
- runtime validation of API responses.

### 10.2 Optional local Node.js package

A future `@aiprov/core` may support local C2PA and structural checks using the current CAI JavaScript/Node packages. It must pass the same conformance fixtures as Python before being labeled equivalent.

Do not initially port SynthID/ML detectors to TypeScript. Instead:

- call the Python service;
- invoke an isolated Python worker only for a desktop/local product; or
- later extract stable algorithmic components into Rust and expose native bindings or WASM.

### 10.3 Why not Node.js first

Node.js is excellent for API gateways, web integrations and client SDKs. It is weaker as the canonical engine here because most current watermark and forensic research code, tokenizers, detector training code and evaluation tooling are Python-native. A Node-first implementation would either omit important capabilities or shell out to Python, creating more operational complexity.

## 11. Configuration

Configuration priority:

1. command-line flags;
2. environment variables;
3. YAML/TOML configuration file;
4. safe defaults.

Example:

```yaml
server:
  bind: 127.0.0.1
  max_upload_bytes: 104857600
  request_timeout_seconds: 30
  retain_results: false

analysis:
  default_policy: default
  remote_adapters_enabled: false
  raw_manifest_in_results: false

c2pa:
  verify_trust: true
  trust_list: official
  fetch_remote_manifests: false

detectors:
  synthid_customer:
    enabled: false
    configurations: []
```

Secrets must be references, not inline values in ordinary configuration files.

## 12. Privacy and security

### 12.1 Default privacy posture

- Analyze locally by default.
- Do not retain uploaded content.
- Do not log text, raw metadata or media bytes.
- Do not call external providers unless both the deployment and request permit it.
- Hashes in logs must be configurable because content hashes can themselves be sensitive correlation identifiers.
- Document every remote adapter's data destination.

### 12.2 Untrusted file handling

Uploads are hostile input. The service must:

- validate byte signatures and reject type confusion;
- cap request bytes, decoded dimensions, frame counts and duration;
- use temporary directories with restrictive permissions;
- execute native codecs/parsers in non-root sandboxed workers;
- set CPU, memory and wall-clock limits;
- disable macros, scripts and embedded active content;
- avoid archive extraction in v1;
- limit remote-manifest downloads and redirects;
- keep parser and codec dependencies patched;
- delete temporary content after analysis;
- sanitize filenames and never use them as paths.

These controls follow the defense-in-depth direction in the [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).

### 12.3 Authentication and abuse controls

The local CLI and localhost server need no built-in authentication. Internet-facing deployments should support:

- hashed API keys or delegated authentication at a gateway;
- per-key quotas and rate limits;
- maximum concurrent analyses;
- separate permission for remote-provider calls;
- audit events without raw content;
- request IDs and structured security logs.

### 12.4 Supply-chain controls

- Pin dependencies with hashes in release builds.
- Generate an SBOM.
- Sign release artifacts and container images.
- Verify downloaded model checksums.
- Never download executable model code at request time.
- Require explicit allowlisting for third-party detector plugins.
- Publish a vulnerability-reporting policy.

## 13. Threat model

The test and product model must cover:

- metadata stripping and re-encoding;
- screenshots and screen recordings;
- crop, resize, compression, filters and added noise;
- partial copying or splicing;
- a human editing AI output;
- an AI proofreading human output;
- paraphrasing and translation;
- short and highly constrained text;
- mixed human/AI documents;
- forged unsigned metadata claiming a provider;
- replayed or copied manifests with invalid content binding;
- untrusted but cryptographically valid certificates;
- deliberately adversarial watermark-removal attacks;
- false positives on predictable human text;
- malicious files targeting parsers.

Text watermarks are not assumed robust against a motivated adversary. Research has demonstrated watermark-removal and rewrite attacks, and NIST recommends viewing provenance, watermarking and content-based detection as complementary techniques rather than a single definitive mechanism. Sources: [NIST AI 100-4](https://www.nist.gov/publications/reducing-risks-posed-synthetic-content-overview-technical-approaches-digital-content) and [SIRA watermark-removal research](https://arxiv.org/html/2505.05190v1).

## 14. Testing and evaluation

### 14.1 Unit tests

- Schema validation and backward compatibility.
- Decision-policy precedence and conflicts.
- MIME detection and size limits.
- Secret redaction.
- Provider-response normalization.
- Timeout, cancellation and partial failure behavior.
- CLI exit codes.

### 14.2 C2PA conformance fixtures

Include or generate fixtures for:

- no manifest;
- valid and trusted manifest;
- valid but untrusted signer;
- malformed manifest;
- altered asset/content-binding failure;
- expired or revoked credentials;
- ingredient chains;
- external manifest disabled/enabled;
- generative-AI digital-source-type assertion;
- ordinary provenance with no AI claim.

Use official conformance resources where licenses allow; do not commit proprietary provider fixtures without permission.

### 14.3 Watermark datasets

For every locally controlled text watermark configuration, build a versioned evaluation set containing:

- independently sampled watermarked and unwatermarked output;
- human-authored material from representative domains;
- multiple lengths and languages;
- low/high temperature and constrained prompts;
- crops, light edits, heavy edits, paraphrases and translations;
- mixed text at controlled proportions.

Training and threshold-selection data must be separate from final evaluation data.

### 14.4 Metrics

Report:

- true-positive rate at fixed false-positive rates, especially 0.1%, 1% and 5%;
- false-positive and false-negative counts;
- precision, recall and AUROC for probabilistic classifiers;
- calibration error and Brier score where probability is exposed;
- accuracy by language, length, domain and transformation;
- detection decay as editing intensity increases;
- latency percentiles and memory consumption;
- provider-adapter availability and rate-limit behavior.

Never publish only aggregate accuracy.

### 14.5 Release gates

A stable detector release requires:

- reproducible evaluation artifacts;
- documented thresholds;
- no secret leakage in fixtures or logs;
- conformance tests on Linux x86_64 and arm64;
- supported Python-version matrix;
- migration notes when detector behavior changes;
- a version bump for rules, calibration or model weights.

## 15. Observability

Expose:

- requests and analyses by modality;
- decision counts;
- detector execution counts, latency and errors;
- timeouts and skipped checks;
- upload-size distribution;
- provider API status and rate limiting;
- worker restarts and resource-limit terminations;
- installed detector/model versions.

Metrics must not include raw user content. Avoid using filenames, text snippets or content hashes as high-cardinality metric labels.

## 16. Versioning and staying current

The ecosystem will change frequently. Maintain three independently versioned layers:

1. `aiprov` software version.
2. Result-schema version.
3. Detector/ruleset/model version.

Maintain a machine-readable provider capability registry containing:

- provider;
- modality;
- generation coverage;
- detection method;
- public/private availability;
- API or SDK status;
- documentation URL;
- last verified date;
- implementation adapter and minimum version.

CI should run scheduled checks that:

- detect dependency and SDK releases;
- verify provider documentation URLs and flag substantive changes for human review;
- run known-positive and known-negative integration fixtures where provider terms permit;
- compare new detector scores against the previous release;
- open an issue rather than silently changing production thresholds.

Provider adapters should be separately releasable plugins when their cadence becomes faster than the core project.

## 17. Open-source project requirements

Recommended project license: Apache-2.0, subject to a final dependency-license review. Include a `NOTICE` file and preserve attribution for C2PA, SynthID and model dependencies.

Repository requirements:

- public roadmap and issue templates;
- `CONTRIBUTING.md` and developer certificate/sign-off policy;
- code of conduct;
- security policy and private vulnerability-reporting route;
- architecture decision records;
- detector/model cards;
- reproducible benchmark command;
- documented distinction between verified provenance and probabilistic detection;
- no marketing claims of perfect or universal detection.

## 18. Delivery phases

### Phase 0 — Research and conformance harness

- Freeze canonical schemas and vocabulary.
- Build provider capability registry.
- Collect licensed C2PA and watermark fixtures.
- Implement the evaluation harness before classifiers.

### Phase 1 — Trustworthy local MVP

- Python library and CLI.
- MIME/size inspection and secure temporary-file handling.
- C2PA validation against configured trust lists.
- Structural text inspection.
- Common evidence and decision model.
- JSON/pretty/NDJSON output.
- Full unit and conformance suite.

This release deliberately does not claim universal text detection.

### Phase 2 — HTTP service and SDK

- FastAPI service and OpenAPI 3.1 document.
- Synchronous text/file endpoints.
- Optional jobs for large input.
- Capability endpoint and operational health.
- Generated Python and TypeScript clients.
- Container image, SBOM and signed releases.

### Phase 3 — Watermark adapters

- Customer-controlled SynthID Text configurations.
- OpenAI image/audio verification adapter where access permits.
- Google private-preview image adapter where access permits.
- Claude adapter after Anthropic publishes supported detection documentation.
- Provider contract tests and privacy disclosures.

### Phase 4 — Experimental forensic plugins

- Carefully selected image/audio/video classifiers.
- Optional experimental general text classifiers.
- Model cards, calibration datasets and transformation robustness reports.
- Region/segment-level evidence where supported.

### Phase 5 — Portability

- Decide from actual adoption whether local Node.js detection is needed.
- Add Node-local C2PA support if demanded.
- Move shared native algorithms to Rust only when it reduces duplication.
- Require cross-runtime conformance parity before declaring equivalent support.

## 19. MVP acceptance criteria

The MVP is acceptable when:

1. The same core powers library and CLI results.
2. Known C2PA states are correctly distinguished: absent, invalid, valid-untrusted and trusted.
3. A provider name is asserted only from a trusted mapping, not free-form metadata.
4. `no_supported_signal` is never described as human-created.
5. Every result lists detectors run, skipped and failed, with versions.
6. The engine remains useful with all network access disabled.
7. Uploaded content is not retained or logged by default.
8. Malformed and oversized files fail safely.
9. Decision policy and result schema are fully unit-tested.
10. The documentation clearly distinguishes provenance, watermarking and probabilistic classification.

## 20. Recommended first implementation decisions

- Use Python 3.11–3.13 and Pydantic v2.
- Use FastAPI and Typer around a framework-independent core.
- Use `c2pa-python`, not a home-grown C2PA parser.
- Keep remote provider adapters off by default.
- Do not ship a generic text classifier in the first stable release.
- Support customer-keyed SynthID Text as an optional extra after the C2PA MVP.
- Publish JSON Schema and OpenAPI before generating Node.js bindings.
- Make the TypeScript package an API client first.
- Consider Rust only for stable, performance-critical cross-language components.

## 21. Final feasibility conclusion

The solution is feasible in both Python and Node.js, but the same feature depth is not currently economical in both runtimes. Python provides the best chance of remaining current with watermark research and forensic models, while Node.js provides excellent integration ergonomics.

The strongest open-source product is therefore not a binary “AI detector.” It is an extensible provenance engine that can say:

- “This trusted provider signed this asset as generated.”
- “A compatible watermark was detected.”
- “A forensic model found probabilistic evidence, with these limitations.”
- “No supported signal was found; origin remains unknown.”

That framing is technically defensible, compatible with emerging provider systems, and capable of improving as Anthropic, Google, OpenAI and the C2PA ecosystem publish new detection interfaces.

