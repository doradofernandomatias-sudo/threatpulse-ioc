from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from threatpulse import cves as nvd
from threatpulse.cache import Cache
from threatpulse.check import normalize, verdict
from threatpulse.http import HTTP, FetchError
from threatpulse.report import Format, Report, emit
from threatpulse.sources import IOC_SOURCES, KEV

app = typer.Typer(no_args_is_help=True, help="Look up indicators and recent CVEs without API keys.")
ReportFormat = Annotated[
    Format | None, typer.Option("--format", help="Report format (md or json).")
]
OutputFile = Annotated[Path | None, typer.Option("--output", help="Save the report to this file.")]


def deliver(report: Report, format_: Format | None, output: Path | None) -> None:
    try:
        emit(report, format_, output, Console())
    except OSError as exc:
        raise typer.BadParameter(str(exc), param_hint="--output") from exc


@app.command()
def update(format_: ReportFormat = None, output: OutputFile = None) -> None:
    """Refresh IOC feeds and CISA KEV when their cached copies expire."""
    cache = Cache()
    rows = []
    with HTTP() as http:
        for source in (*IOC_SOURCES, KEV):
            result = cache.refresh(source, http)
            rows.append({"source": source.name, "status": result.state, "error": result.error})
    deliver(Report("update", tables={"sources": rows}), format_, output)
    if any(row["error"] for row in rows):
        raise typer.Exit(1)


@app.command()
def check(indicator: str, format_: ReportFormat = None, output: OutputFile = None) -> None:
    """Check an IP address, domain or HTTP(S) URL against the local IOC cache."""
    try:
        value = normalize(indicator)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="indicator") from exc
    cache = Cache()
    matches = []
    coverage = []
    for source in IOC_SOURCES:
        state = cache.state(source)
        try:
            data = cache.read(source)
        except FetchError:
            state = "unavailable"
        else:
            if data.matches(value):
                matches.append(
                    {"source": source.name, "confidence": source.confidence, "status": state}
                )
        coverage.append({"source": source.name, "status": state})
    fields = {
        "indicator": value.value,
        "kind": value.kind,
        "verdict": verdict([match["confidence"] for match in matches]),
    }
    deliver(Report("check", fields, {"matches": matches, "coverage": coverage}), format_, output)


@app.command()
def cves(
    days: Annotated[
        int, typer.Option(min=1, max=120, help="Recent publication window in days.")
    ] = 7,
    keyword: Annotated[str | None, typer.Option(help="NVD keyword search.")] = None,
    format_: ReportFormat = None,
    output: OutputFile = None,
) -> None:
    """List recent NVD CVEs by CVSS, with CISA KEV membership when available."""
    cache = Cache()
    with HTTP() as http:
        refresh = cache.refresh(KEV, http)
        try:
            kev = cache.read(KEV)
        except FetchError:
            kev = None
        try:
            items = nvd.recent(http, days, keyword, kev)
        except FetchError as exc:
            fields = {"days": days, "keyword": keyword, "error": str(exc)}
            deliver(Report("cves", fields, {"cves": []}), format_, output)
            raise typer.Exit(1) from exc
    fields = {
        "days": days,
        "keyword": keyword,
        "kev_status": cache.state(KEV) if kev is not None else "unavailable",
        "kev_refresh_error": refresh.error,
    }
    deliver(Report("cves", fields, {"cves": [asdict(item) for item in items]}), format_, output)
    if kev is None:
        raise typer.Exit(1)
