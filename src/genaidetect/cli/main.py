"""``genaidetect`` command-line interface (spec section 9).

Exit codes:

* ``0`` — analysis completed, regardless of the decision;
* ``1`` — operational or input failure;
* ``2`` — a configured ``--fail-on`` condition matched (for CI gating);
* ``3`` — a partial detector failure while ``--strict`` is enabled.

Human output never says "human-written"; the strongest negative statement is
"no supported signal detected".
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from genaidetect import __version__
from genaidetect.cli import output
from genaidetect.config import Settings, load_settings
from genaidetect.errors import GenAIDetectError
from genaidetect.models import AnalysisResult, Decision

app = typer.Typer(
    name="genaidetect",
    help="Content provenance & synthetic-content signal analyzer. "
    "Reports verifiable evidence — never proof of human authorship.",
    no_args_is_help=True,
    add_completion=False,
)
analyze_app = typer.Typer(no_args_is_help=True, help="Analyze text or files.")
c2pa_app = typer.Typer(no_args_is_help=True, help="C2PA / Content Credentials tools.")
detectors_app = typer.Typer(no_args_is_help=True, help="Inspect installed detectors.")
app.add_typer(analyze_app, name="analyze")
app.add_typer(c2pa_app, name="c2pa")
app.add_typer(detectors_app, name="detectors")

_FAIL_ON: dict[str, set[Decision]] = {
    "never": set(),
    "verified": {Decision.VERIFIED_PROVIDER_GENERATED},
    "watermark": {Decision.VERIFIED_PROVIDER_GENERATED, Decision.WATERMARK_DETECTED},
    "likely": {
        Decision.VERIFIED_PROVIDER_GENERATED,
        Decision.WATERMARK_DETECTED,
        Decision.LIKELY_SYNTHETIC,
    },
}


def _fail(message: str) -> typer.Exit:
    typer.secho(f"error: {message}", fg=typer.colors.RED, err=True)
    return typer.Exit(1)


def _settings(config: str | None, allow_remote: bool) -> Settings:
    settings = load_settings(config)
    if allow_remote:
        settings.analysis.remote_adapters_enabled = True
    return settings


def _emit(result: AnalysisResult, fmt: str, fail_on: str, strict: bool) -> None:
    typer.echo(output.render(result, fmt))
    if fail_on != "never" and result.decision in _FAIL_ON.get(fail_on, set()):
        raise typer.Exit(2)
    if strict and output.has_detector_failure(result):
        raise typer.Exit(3)


@app.command()
def version() -> None:
    """Print the genaidetect version."""
    typer.echo(__version__)


@analyze_app.command("text")
def analyze_text_cmd(
    text: str | None = typer.Argument(None, help="Text to analyze."),
    stdin: bool = typer.Option(False, "--stdin", help="Read text from standard input."),
    fmt: str = typer.Option("pretty", "--format", help="json | pretty | ndjson."),
    detector: list[str] | None = typer.Option(None, "--detector", "-d"),
    policy: str | None = typer.Option(None, "--policy"),
    include_details: bool = typer.Option(False, "--include-details"),
    fail_on: str = typer.Option("never", "--fail-on"),
    strict: bool = typer.Option(False, "--strict"),
    config: str | None = typer.Option(None, "--config"),
) -> None:
    """Analyze a text string."""
    from genaidetect.orchestrator import analyze_text as run

    content = sys.stdin.read() if stdin else text
    if content is None:
        raise _fail("provide TEXT or use --stdin")
    try:
        result = run(
            content,
            settings=load_settings(config),
            detectors=list(detector) if detector else None,
            policy=policy,
            include_details=include_details,
        )
    except GenAIDetectError as exc:
        raise _fail(str(exc)) from exc
    _emit(result, fmt, fail_on, strict)


@analyze_app.command("file")
def analyze_file_cmd(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True),
    fmt: str = typer.Option("pretty", "--format"),
    detector: list[str] | None = typer.Option(None, "--detector", "-d"),
    policy: str | None = typer.Option(None, "--policy"),
    local_only: bool = typer.Option(False, "--local-only"),
    allow_remote: bool = typer.Option(False, "--allow-remote"),
    timeout: float | None = typer.Option(None, "--timeout"),
    include_details: bool = typer.Option(False, "--include-details"),
    fail_on: str = typer.Option("never", "--fail-on"),
    strict: bool = typer.Option(False, "--strict"),
    config: str | None = typer.Option(None, "--config"),
) -> None:
    """Analyze a file on disk."""
    from genaidetect.orchestrator import analyze_file as run

    if allow_remote and local_only:
        raise _fail("--allow-remote and --local-only are mutually exclusive")
    try:
        result = run(
            path,
            settings=_settings(config, allow_remote),
            detectors=list(detector) if detector else None,
            policy=policy,
            include_details=include_details,
            allow_remote=allow_remote and not local_only,
        )
    except GenAIDetectError as exc:
        raise _fail(str(exc)) from exc
    _emit(result, fmt, fail_on, strict)


@analyze_app.command("batch")
def analyze_batch_cmd(
    input_path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True),
    output_path: Path | None = typer.Option(None, "--output", "-o"),
    policy: str | None = typer.Option(None, "--policy"),
    include_details: bool = typer.Option(False, "--include-details"),
    fail_on: str = typer.Option("never", "--fail-on"),
    strict: bool = typer.Option(False, "--strict"),
    config: str | None = typer.Option(None, "--config"),
) -> None:
    """Analyze newline-delimited JSON items ({"text": ...} or {"file": ...})."""
    from genaidetect.orchestrator import analyze_file, analyze_text

    settings = load_settings(config)
    sink = output_path.open("w", encoding="utf-8") if output_path else sys.stdout
    matched = False
    failure = False
    try:
        for line_no, raw in enumerate(input_path.read_text("utf-8").splitlines(), 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                item = json.loads(raw)
                if "text" in item:
                    result = analyze_text(
                        item["text"], settings=settings, policy=policy,
                        include_details=include_details,
                    )
                elif "file" in item:
                    result = analyze_file(
                        item["file"], settings=settings, policy=policy,
                        include_details=include_details,
                    )
                else:
                    raise ValueError("each item needs a 'text' or 'file' key")
            except Exception as exc:
                sink.write(json.dumps({"line": line_no, "error": str(exc)}) + "\n")
                failure = True
                continue
            sink.write(output.result_to_ndjson(result) + "\n")
            if fail_on != "never" and result.decision in _FAIL_ON.get(fail_on, set()):
                matched = True
            if output.has_detector_failure(result):
                failure = True
    finally:
        if output_path:
            sink.close()
    if matched:
        raise typer.Exit(2)
    if strict and failure:
        raise typer.Exit(3)


@c2pa_app.command("inspect")
def c2pa_inspect_cmd(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True),
    fmt: str = typer.Option("pretty", "--format"),
    config: str | None = typer.Option(None, "--config"),
) -> None:
    """Inspect only the C2PA / Content Credentials of a file."""
    from genaidetect.orchestrator import analyze_file

    try:
        result = analyze_file(
            path, settings=load_settings(config), detectors=["c2pa"],
            include_details=True,
        )
    except GenAIDetectError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(output.render(result, fmt))


@app.command()
def capabilities(
    fmt: str = typer.Option("pretty", "--format", help="json | pretty."),
    config: str | None = typer.Option(None, "--config"),
) -> None:
    """Show installed detectors, providers and the provider capability registry."""
    from genaidetect.capabilities import build_capabilities

    caps = build_capabilities(load_settings(config))
    if fmt == "json":
        typer.echo(caps.model_dump_json(indent=2))
        return
    typer.echo(f"genaidetect {caps.software_version} (schema {caps.schema_version})")
    typer.echo("\nDetectors:")
    for det in caps.detectors:
        extra = f" [extra: {det.requires_extra}]" if det.requires_extra else ""
        typer.echo(
            f"  • {det.id} v{det.version} [{det.evidence_class}] "
            f"{det.execution}/{det.privacy} — {det.health.status.value}{extra}"
        )
    typer.echo("\nProvider adapters (remote, disabled unless configured):")
    for prov in caps.providers:
        typer.echo(f"  • {prov.id} v{prov.version} — {prov.health.status.value}")
    typer.echo("\nDecision policies:")
    for pol in caps.policies:
        typer.echo(f"  • {pol.id}: {pol.description}")


@detectors_app.command("list")
def detectors_list_cmd(
    config: str | None = typer.Option(None, "--config"),
) -> None:
    """List installed detectors and provider adapters."""
    from genaidetect.capabilities import build_capabilities

    caps = build_capabilities(load_settings(config))
    for det in [*caps.detectors, *caps.providers]:
        modalities = ",".join(det.modalities)
        typer.echo(
            f"{det.id}\tv{det.version}\t{det.evidence_class}\t{modalities}\t"
            f"{det.health.status.value}"
        )


@app.command()
def doctor(
    config: str | None = typer.Option(None, "--config"),
) -> None:
    """Run environment diagnostics for detectors and optional dependencies."""
    from genaidetect.capabilities import build_capabilities

    ok = True
    typer.echo(f"genaidetect {__version__} · Python {sys.version.split()[0]}")

    for extra, module in [
        ("c2pa", "c2pa"),
        ("server", "fastapi"),
        ("synthid", "transformers"),
        ("providers", "httpx"),
        ("yaml", "yaml"),
    ]:
        present = _module_available(module)
        mark = "✓" if present else "·"
        state = "installed" if present else f"not installed (pip install genaidetect[{extra}])"
        typer.echo(f"  {mark} extra '{extra}': {state}")

    try:
        settings = load_settings(config)
        caps = build_capabilities(settings)
    except Exception as exc:
        typer.secho(f"  ✗ configuration/registry error: {exc}", fg=typer.colors.RED)
        raise typer.Exit(1) from exc

    typer.echo("\nDetector health:")
    for det in [*caps.detectors, *caps.providers]:
        healthy = det.health.status.value == "healthy"
        mark = "✓" if healthy else ("·" if det.health.status.value == "degraded" else "!")
        detail = f" — {det.health.detail}" if det.health.detail else ""
        typer.echo(f"  {mark} {det.id}: {det.health.status.value}{detail}")

    typer.echo("\nRemote adapters enabled: " f"{settings.analysis.remote_adapters_enabled}")
    typer.echo("Result retention: " f"{settings.server.retain_results}")
    if not ok:
        raise typer.Exit(1)


@app.command()
def serve(
    host: str | None = typer.Option(None, "--host"),
    port: int | None = typer.Option(None, "--port"),
    config: str | None = typer.Option(None, "--config"),
    reload: bool = typer.Option(False, "--reload"),
) -> None:
    """Run the HTTP API (requires the 'server' extra)."""
    try:
        import uvicorn
    except ModuleNotFoundError as exc:
        raise _fail(
            "the HTTP server requires the 'server' extra: pip install genaidetect[server]"
        ) from exc

    settings = load_settings(config)
    bind = host or settings.server.bind
    bind_port = port or settings.server.port
    typer.echo(f"Serving genaidetect API on http://{bind}:{bind_port} (docs at /docs)")
    uvicorn.run(
        "genaidetect.api.app:app",
        host=bind,
        port=bind_port,
        reload=reload,
    )


def _module_available(name: str) -> bool:
    import importlib.util

    return importlib.util.find_spec(name) is not None


if __name__ == "__main__":  # pragma: no cover
    app()
