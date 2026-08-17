#!/usr/bin/env python
"""Export JSON Schemas for the public data model.

Run ``python scripts/export_schemas.py`` to (re)generate the files under
``schemas/``. CI runs this with ``--check`` to ensure the committed schemas match
the Pydantic models, so the language-neutral contract can never silently drift
from the implementation (spec 8.3, 16).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from genaidetect import SCHEMA_VERSION
from genaidetect.models import AnalysisResult, DetectorManifest

SCHEMAS_DIR = Path(__file__).resolve().parent.parent / "schemas"

TARGETS = {
    "result.schema.json": AnalysisResult,
    "detector-manifest.schema.json": DetectorManifest,
}


def _schema(model: type) -> str:
    schema = model.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["x-genaidetect-schema-version"] = SCHEMA_VERSION
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Export or check JSON Schemas.")
    parser.add_argument("--check", action="store_true", help="Fail if files are stale.")
    args = parser.parse_args()

    SCHEMAS_DIR.mkdir(exist_ok=True)
    stale: list[str] = []
    for filename, model in TARGETS.items():
        target = SCHEMAS_DIR / filename
        rendered = _schema(model)
        if args.check:
            current = target.read_text() if target.exists() else ""
            if current != rendered:
                stale.append(filename)
        else:
            target.write_text(rendered)
            print(f"wrote {target.relative_to(SCHEMAS_DIR.parent)}")

    if args.check and stale:
        print("Stale schemas (run scripts/export_schemas.py):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
