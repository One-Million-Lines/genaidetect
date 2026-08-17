# Summary

<!-- What does this PR change and why? -->

## Type of change

- [ ] Bug fix
- [ ] New detector / provider adapter
- [ ] Feature
- [ ] Docs
- [ ] Refactor / chore

## Checklist

- [ ] Commits are signed off (`git commit -s`) per the DCO
- [ ] `ruff check src tests` passes
- [ ] `mypy` passes
- [ ] `pytest -q` passes
- [ ] `python scripts/export_schemas.py --check` passes (or schema bump + regen)
- [ ] Added/updated tests for the change
- [ ] Updated `CHANGELOG.md`
- [ ] The engine still never claims human authorship, and no forensic/structural
      detector emits `verified_provider_generated` / `watermark_detected`
- [ ] No secrets or raw user content added to results, logs or fixtures

## Version impact

<!-- Did you change the software version, SCHEMA_VERSION, or a detector version? -->

## Notes for reviewers
