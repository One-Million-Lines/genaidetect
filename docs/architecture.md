# Architecture

genaidetect is a single canonical **Python detection engine** wrapped by three
interfaces — a library, a CLI and an HTTP API — that all share the exact same core
so they can never disagree on a verdict.

```
                       ┌──────────────────────────────────────┐
   library  ─────────► │                                      │
   CLI      ─────────► │            Orchestrator              │
   HTTP API ─────────► │  (digest · mime · limits · select ·  │
                       │   concurrency · normalize · policy)  │
                       └───────────────┬──────────────────────┘
                                       │
              ┌────────────────────────┼────────────────────────┐
              ▼                        ▼                         ▼
        Detector registry        Provider registry          Decision policy
        (entry points)           (remote adapters)          (pure function)
              │                        │
   ┌──────────┼───────────┐    ┌───────┴───────────┐
   ▼          ▼           ▼    ▼        ▼           ▼
 c2pa   structural_text  synthid  openai  google  anthropic
```

## Modules

| Module | Responsibility |
|---|---|
| `models.py` | The canonical, versioned result schema (Pydantic v2) and the runtime `ContentInput` / `AnalysisContext`. |
| `policy.py` | `decide()` — a **pure** function mapping signals → decision, confidence, provider, ordered signals, limitations. |
| `orchestrator.py` | Builds the `ContentInput` (digest, MIME-from-bytes, size limits, secure temp file), selects detectors, runs them concurrently under deadlines, normalizes to `Signal`/`Check`, applies policy. |
| `detectors/` | The `Detector` protocol, the entry-point registry, and the built-in detectors. |
| `providers/` | Remote provider adapters (remote detectors) — disabled unless configured and permitted. |
| `capabilities.py` | Installed-capability reporting + the machine-readable provider capability registry. |
| `config.py` | Layered settings: flags > env > file > defaults. Secrets are references. |
| `api/`, `cli/` | Thin FastAPI and Typer shells over the core. |

## Three independently versioned layers (spec 16)

1. **Software version** — `genaidetect.__version__` (package release).
2. **Result-schema version** — `genaidetect.SCHEMA_VERSION` (the JSON contract).
3. **Detector / ruleset / model version** — each detector's `manifest.version` and
   `ruleset_version`.

A change to calibration, rules or model weights requires a detector version bump;
a breaking change to the JSON contract bumps the schema version; a breaking HTTP
change bumps the URL prefix (`/v1`). Additive detector `details` never require a
new major version, and generated clients must tolerate unknown enum values.

## The detector contract

A detector is any object with a `DetectorManifest` and two coroutines:

```python
class Detector(Protocol):
    manifest: DetectorManifest
    async def analyze(self, content: ContentInput, context: AnalysisContext) -> list[Signal]: ...
    async def health(self) -> DetectorHealth: ...
```

* Return an **empty list** when nothing was found — that is a *completed* check.
* Raise **`DetectorSkip(reason, detail)`** when you cannot run for a known reason
  (missing optional dependency, not configured, content too short). That becomes a
  *skipped* check — never an HTTP failure.
* Let unexpected exceptions propagate; the orchestrator records them as *error*
  checks and isolates them so one detector can never sink the analysis.

Detectors are discovered through the `genaidetect.detectors` entry-point group,
identically to third-party plugins, with an optional allowlist for hardened
deployments. Providers use the `genaidetect.providers` group.

## Orchestration guarantees

* Immutable inputs; large assets referenced by a 0600 temp file, not copied.
* Independent detectors run concurrently with per-detector deadlines and are
  cancelled on timeout.
* Deterministic signal ordering by evidence precedence.
* Every selected detector yields exactly one `Check`, with its version.
* Policy evaluation is a separate, pure, unit-tested function.

## Why Python first

Most current watermark and forensic research, tokenizers and evaluation tooling —
SynthID Text, Transformers, PyTorch, the CAI `c2pa-python` binding — are
Python-native. A language-neutral OpenAPI 3.1 contract lets a TypeScript/Node
client (and future runtimes) call the same engine without re-implementing it. See
the specification, sections 1 and 10.
