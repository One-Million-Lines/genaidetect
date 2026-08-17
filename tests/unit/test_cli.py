"""CLI tests: output formats, human phrasing and exit codes (spec section 9)."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from genaidetect.cli.main import app
from genaidetect.models import (
    AnalysisResult,
    Check,
    CheckStatus,
    ConfidenceLabel,
    Decision,
    InputDescriptor,
    Modality,
)

runner = CliRunner()


def _fake_result(decision: Decision, *, error_check: bool = False) -> AnalysisResult:
    checks = [Check(detector_id="structural_text", status=CheckStatus.COMPLETED)]
    if error_check:
        checks.append(Check(detector_id="c2pa", status=CheckStatus.ERROR, reason="boom"))
    return AnalysisResult(
        input=InputDescriptor(
            media_type="text/plain", modality=Modality.TEXT, size_bytes=3, sha256="a" * 64
        ),
        decision=decision,
        confidence_label=ConfidenceLabel.HIGH,
        checks=checks,
    )


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == __import__("genaidetect").__version__


def test_analyze_text_clean_exit_zero() -> None:
    result = runner.invoke(app, ["analyze", "text", "A normal sentence."])
    assert result.exit_code == 0
    assert "No supported signal detected" in result.stdout


def test_output_never_says_human() -> None:
    result = runner.invoke(app, ["analyze", "text", "anything at all"])
    assert "human-written" not in result.stdout.lower()
    assert "human_generated" not in result.stdout.lower()


def test_json_format_is_valid_json() -> None:
    result = runner.invoke(app, ["analyze", "text", "hello", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "1.0"
    assert payload["decision"] == "no_supported_signal"


def test_stdin_input() -> None:
    result = runner.invoke(app, ["analyze", "text", "--stdin"], input="piped content")
    assert result.exit_code == 0


def test_missing_text_is_operational_failure() -> None:
    result = runner.invoke(app, ["analyze", "text"])
    assert result.exit_code == 1


def test_fail_on_verified_exits_two(monkeypatch) -> None:
    monkeypatch.setattr(
        "genaidetect.orchestrator.analyze_text",
        lambda *a, **k: _fake_result(Decision.VERIFIED_PROVIDER_GENERATED),
    )
    result = runner.invoke(
        app, ["analyze", "text", "x", "--fail-on", "verified"]
    )
    assert result.exit_code == 2


def test_fail_on_not_triggered_exits_zero(monkeypatch) -> None:
    monkeypatch.setattr(
        "genaidetect.orchestrator.analyze_text",
        lambda *a, **k: _fake_result(Decision.NO_SUPPORTED_SIGNAL),
    )
    result = runner.invoke(app, ["analyze", "text", "x", "--fail-on", "verified"])
    assert result.exit_code == 0


def test_strict_partial_failure_exits_three(monkeypatch) -> None:
    monkeypatch.setattr(
        "genaidetect.orchestrator.analyze_text",
        lambda *a, **k: _fake_result(Decision.NO_SUPPORTED_SIGNAL, error_check=True),
    )
    result = runner.invoke(app, ["analyze", "text", "x", "--strict"])
    assert result.exit_code == 3


def test_capabilities_command() -> None:
    result = runner.invoke(app, ["capabilities"])
    assert result.exit_code == 0
    assert "structural_text" in result.stdout


def test_detectors_list_command() -> None:
    result = runner.invoke(app, ["detectors", "list"])
    assert result.exit_code == 0
    assert "c2pa" in result.stdout


def test_doctor_command() -> None:
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "genaidetect" in result.stdout


def test_batch_ndjson(tmp_path) -> None:
    inp = tmp_path / "in.ndjson"
    inp.write_text('{"text": "first"}\n{"text": "second"}\n')
    out = tmp_path / "out.ndjson"
    result = runner.invoke(app, ["analyze", "batch", str(inp), "--output", str(out)])
    assert result.exit_code == 0
    lines = out.read_text().strip().splitlines()
    assert len(lines) == 2
    assert all(json.loads(line)["schema_version"] == "1.0" for line in lines)
