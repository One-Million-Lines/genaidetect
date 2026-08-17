# Authoring a detector

A detector is any object with a `DetectorManifest` and two coroutines. Built-in
detectors are registered exactly like third-party ones, so this guide applies to
both.

## 1. Implement the detector

```python
from genaidetect.detectors.base import BaseDetector, DetectorSkip
from genaidetect.models import (
    AnalysisContext, ContentInput, DetectorManifest, EvidenceClass,
    ExecutionLocation, Modality, PrivacyPosture, Signal, SignalStatus,
    SignalStrength, SignalSupports,
)


class MyDetector(BaseDetector):
    manifest = DetectorManifest(
        id="my_detector",
        version="1.0.0",
        display_name="My detector",
        description="What it does, in one sentence.",
        evidence_class=EvidenceClass.FORENSIC_CLASSIFIER,
        modalities=[Modality.IMAGE],
        execution=ExecutionLocation.LOCAL,
        privacy=PrivacyPosture.ON_DEVICE,
        enabled_by_default=False,        # opt-in for anything probabilistic
        requires_extra="my_extra",       # optional dependency group, if any
        ruleset_version="2026-08-17",
    )

    async def analyze(self, content: ContentInput, context: AnalysisContext) -> list[Signal]:
        if content.size_bytes < 1024:
            raise DetectorSkip("content_too_short", "Need at least 1 KiB.")
        score = my_model_score(content.read_bytes())   # your logic
        return [
            Signal(
                evidence_class=self.manifest.evidence_class,
                supports=SignalSupports.SYNTHETIC_GENERATION,
                detector=self.manifest.ref(),
                status=SignalStatus.DETECTED if score > 0.8 else SignalStatus.NOT_DETECTED,
                strength=SignalStrength.MODERATE,
                score=round(score, 4),
                threshold=0.8,
                limitations=["Probabilistic; see the model card."],
            )
        ]
```

## Contract rules

- **Empty list = completed check.** Return `[]` when you found nothing.
- **`DetectorSkip` = skipped check.** Use it for missing dependency, not
  configured, content too short, unsupported sub-format. Never for real bugs.
- **Never raise for content problems.** Only unexpected failures should propagate
  (they become `error` checks and are isolated).
- **Never emit `verified_provider_generated` or `watermark_detected` from a
  forensic classifier or structural detector** — those are reserved for
  cryptographic provenance and positively-detected watermarks/attestations.
- **Redact secrets.** Put only non-secret identifiers (e.g. `key_id`) in a signal.
- **Sanitize extracted strings** before they can reach logs or output.

## 2. Register it via an entry point

In your package's `pyproject.toml`:

```toml
[project.entry-points."genaidetect.detectors"]
my_detector = "my_package.detector:MyDetector"
```

Reinstall (`pip install -e .`) and it will appear in `genaidetect detectors list`.
Remote provider adapters use the `genaidetect.providers` group and subclass
`genaidetect.providers.base.ProviderAdapter` (they are disabled unless configured
and permitted).

## 3. Ship a model card (probabilistic detectors)

Every forensic classifier must document (spec 5.6):

- task and modalities; training-data sources and licenses;
- evaluated generators, transformations and languages;
- threshold-selection methodology;
- TPR at fixed FPR (report 0.1%, 1%, 5%), AUROC, precision/recall, calibration
  error / Brier score;
- known demographic, linguistic and domain limitations;
- susceptibility to resizing, compression, paraphrasing and adversarial changes;
- model checksum and version.

Populate the manifest's `calibration` (`CalibrationRef`) so the policy can label
confidence honestly. Uncalibrated classifiers are capped at `low` confidence.

## 4. Test it

- Unit-test your interpretation logic as a pure function where possible (see how
  `detectors/c2pa.py` separates `extract_findings` / `interpret_findings`).
- Add fixtures for the states you claim to distinguish.
- Verify no secret or raw content appears in emitted signals.
