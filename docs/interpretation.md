# Interpreting results

genaidetect is built around one principle:

> **Report what can be demonstrated — never turn missing evidence into proof of
> human authorship.**

There is no `human_generated` decision. "No watermark" never means "a human wrote
this."

## Evidence classes

Every `signal` belongs to exactly one class, from strongest to weakest:

| Class | Meaning |
|---|---|
| `signed_provenance` | Cryptographically validated claim bound to the asset (trusted C2PA). |
| `provider_attestation` | A provider's own verification service reports its signal. |
| `embedded_watermark` | A statistical/signal watermark detected with a compatible detector (SynthID). |
| `forensic_classifier` | Probabilistic inference from content features. |
| `structural_marker` | Non-cryptographic marker (invisible Unicode, declared metadata) — **informational only**. |

## Decisions

| Decision | What it means | You may say | You must not say |
|---|---|---|---|
| `verified_provider_generated` | Trusted, content-bound provenance explicitly indicates generative AI. | "A trusted provider signed this as AI-generated." | "The author is X." |
| `watermark_detected` | A supported watermark or attestation was positively detected. | "A compatible watermark was found." | "Definitely 100% AI." |
| `likely_synthetic` | Calibrated forensic classifier(s) crossed the policy threshold. | "A model found probabilistic evidence, with limits." | "Proven AI." |
| `verified_provenance` | Provenance is trusted but makes no AI claim. | "Provenance is verified." | "Verified human." |
| `invalid_provenance` | Provenance exists but validation, trust or content binding failed. | "Provenance is present but not trustworthy." | "Therefore human/AI." |
| `conflicting_signals` | Strong signals disagree. | "Signals conflict; needs review." | Pick one silently. |
| `no_supported_signal` | Checks completed; no supported positive evidence. | "No supported signal; origin unknown." | "Human-written." |
| `inconclusive` | Analysis could not complete a supported check (too short, unsupported, all detectors skipped/failed). | "Inconclusive." | "Human-written." |

## Confidence labels

`high` / `medium` / `low` / `not_applicable` are **policy-derived labels, not
fabricated percentages**. Unrelated scores (a C2PA signature state, a watermark
p-value, an image-classifier probability) are never fused into one universal
number. Each signal instead carries its own `score`, `threshold` and `calibration`.

## Precedence & conflicts

Stronger evidence wins; a weaker signal never silently overrides a stronger one:

1. Trusted, content-bound signed provenance
2. Provider watermark / attestation
3. Locally-controlled keyed watermark
4. Calibrated forensic classifiers
5. Structural / descriptive metadata

When a trusted capture-origin credential disagrees with a strong synthetic
watermark or classifier, the result is `conflicting_signals` and **both** signals
are preserved for human review.

## C2PA states

genaidetect distinguishes, and reports in `signal.details.manifest_state`:

| State | Decision | Provider named? |
|---|---|---|
| No manifest | `no_supported_signal` (with a completed check) | — |
| Trusted + AI source type | `verified_provider_generated` | Yes (from the trusted signer) |
| Trusted + capture / no AI claim | `verified_provenance` | Yes/optional |
| Valid but signer untrusted | `invalid_provenance` | **No** |
| Content binding failed (tampered) | `invalid_provenance` | No |
| Signature invalid / malformed | `invalid_provenance` | No |

A provider is **only** named from a trusted, cryptographically validated signer —
never from a free-form `claim_generator` string. A spoofed "OpenAI" string in an
untrusted manifest yields no attribution.

## Structural markers are not proof

Invisible Unicode, zero-width characters or unusual whitespace are reported as
`structural_marker` signals with `supports: none`. They are informational: some AI
and watermark-removal tools use them, but so do many ordinary documents. They
never change the decision to a positive one.

## Watermark robustness

Text watermarks are **not** assumed robust against a motivated adversary. Research
has demonstrated watermark-removal and rewrite attacks, and NIST recommends
treating provenance, watermarking and content-based detection as complementary.
Detection weakens with heavy editing, paraphrasing, translation, and on short or
highly-constrained text.
