# Contributing to genaidetect

Thanks for helping build an honest content-provenance engine. Contributions of
detectors, provider adapters, fixtures, docs and bug fixes are all welcome.

## Ground rules

genaidetect makes **no marketing claims of perfect or universal detection**, and
it never asserts human authorship. Any contribution that would let the engine say
"this was written by a human" — explicitly or by implication — will be declined.

## Developer Certificate of Origin (DCO)

We use the [DCO](https://developercertificate.org/). Every commit must be signed
off, certifying you have the right to submit it under the project's license:

```bash
git commit -s -m "Your message"
```

This adds a `Signed-off-by: Your Name <you@example.com>` trailer.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Before you open a pull request

Run the full local gate (these are the commands CI runs):

```bash
ruff check src tests            # lint
mypy                            # type-check (strict)
pytest -q                       # tests
python scripts/export_schemas.py --check   # JSON Schema is up to date
```

If you changed the result schema or a detector's behavior:

- regenerate schemas: `python scripts/export_schemas.py`
- bump the appropriate version (software / `SCHEMA_VERSION` / detector `version`)
- add a note to [`CHANGELOG.md`](CHANGELOG.md) and migration notes if behavior
  changed.

## Adding a detector or provider adapter

Read [`docs/detector-authoring.md`](docs/detector-authoring.md). In short:

- implement the `Detector` protocol; return `[]` for "nothing found" and raise
  `DetectorSkip` for known non-runnable conditions;
- keep probabilistic detectors `enabled_by_default=False` and ship a model card;
- never emit `verified_provider_generated` / `watermark_detected` from a forensic
  or structural detector;
- register via the `genaidetect.detectors` (or `genaidetect.providers`)
  entry-point group;
- add tests and fixtures for every state you claim to distinguish.

## Fixtures & licensing

Use official conformance resources where their licenses allow. **Do not commit
proprietary provider fixtures without permission.** Synthetic fixtures (see
`tests/conftest.py`) are preferred for the C2PA state matrix.

## Style

- Python 3.11+, typed, `ruff`-formatted, `mypy --strict`-clean.
- Comment only what needs clarifying.
- Keep the core framework-independent; FastAPI/Typer stay in thin shells.

## Reporting security issues

Please **do not** open a public issue. See [`SECURITY.md`](SECURITY.md).
