"""Command line interface."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.text import Text

from setu_scan import __version__
from setu_scan.cbom_export import write_cbom
from setu_scan.cbom_import import CbomError, import_cboms
from setu_scan.models import ScanResult
from setu_scan.scanner_static import scan_path
from setu_scan.scanner_tls import DEFAULT_TIMEOUT, scan_domains
from setu_scan.setu_mapper import assess_all, print_report, render_markdown

app = typer.Typer(
    help="Discover cryptography and map it to the RBI Q-SAFE SETU post-quantum roadmap.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)

OutCbom = Annotated[
    Optional[Path],
    typer.Option("--out-cbom", dir_okay=False, help="Write a CycloneDX 1.6 CBOM (JSON)."),
]
OutReport = Annotated[
    Optional[Path],
    typer.Option("--out-report", dir_okay=False, help="Write a Markdown gap report."),
]
Timeout = Annotated[
    float, typer.Option("--timeout", min=0.5, max=120, help="Seconds allowed per connection.")
]
NoGitignore = Annotated[
    bool, typer.Option("--no-gitignore", help="Also scan files excluded by .gitignore.")
]


def _console(*, stderr: bool = False) -> Console:
    stream = sys.stderr if stderr else sys.stdout
    if hasattr(stream, "reconfigure"):
        # Certificate names may not fit a legacy Windows code page.
        stream.reconfigure(errors="replace")
    return Console(stderr=stderr)


def _finish(result: ScanResult, out_cbom: Path | None, out_report: Path | None) -> None:
    console = _console()
    assessments = assess_all(result)
    print_report(console, result, assessments)
    try:
        if out_cbom:
            out_cbom.parent.mkdir(parents=True, exist_ok=True)
            write_cbom(out_cbom, result, assessments)
            console.print(Text(f"\nCBOM written to {out_cbom}"))
        if out_report:
            out_report.parent.mkdir(parents=True, exist_ok=True)
            out_report.write_text(render_markdown(result, assessments), encoding="utf-8")
            console.print(Text(f"Report written to {out_report}"))
    except OSError as exc:
        _console(stderr=True).print(Text(f"Could not write output: {exc}", style="red"))
        raise typer.Exit(2) from exc
    if not result.files_scanned and not result.cboms_imported and not any(ep.reachable for ep in result.endpoints):
        # Nothing was examined, so an exit code of 0 would be misleading in CI.
        _console(stderr=True).print("Nothing could be scanned.", style="red")
        raise typer.Exit(1)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"setu-scan {__version__}")
        raise typer.Exit


def _hosts(domains: str) -> list[str]:
    hosts = [host.strip() for host in domains.split(",") if host.strip()]
    if not hosts:
        raise typer.BadParameter("give at least one host", param_hint="--domains")
    return hosts


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version.")
    ] = False,
) -> None:
    pass


@app.command()
def code(
    path: Annotated[Path, typer.Argument(exists=True, help="Directory or file to scan.")],
    out_cbom: OutCbom = None,
    out_report: OutReport = None,
    no_gitignore: NoGitignore = False,
) -> None:
    """Scan source code, configuration, certificates and keys."""
    _finish(scan_path(path, use_gitignore=not no_gitignore), out_cbom, out_report)


@app.command()
def tls(
    domains: Annotated[list[str], typer.Argument(help="Hosts to probe, as host or host:port.")],
    out_cbom: OutCbom = None,
    out_report: OutReport = None,
    timeout: Timeout = DEFAULT_TIMEOUT,
) -> None:
    """Probe live TLS endpoints, including hybrid ML-KEM support."""
    _finish(scan_domains(domains, timeout=timeout), out_cbom, out_report)


@app.command()
def full(
    path: Annotated[Path, typer.Option("--path", exists=True, help="Directory or file to scan.")],
    domains: Annotated[str, typer.Option("--domains", help="Comma-separated hosts to probe.")],
    out_cbom: OutCbom = None,
    out_report: OutReport = None,
    timeout: Timeout = DEFAULT_TIMEOUT,
    no_gitignore: NoGitignore = False,
) -> None:
    """Scan code and live endpoints together."""
    hosts = _hosts(domains)
    result = scan_path(path, use_gitignore=not no_gitignore)
    _finish(result.merge(scan_domains(hosts, timeout=timeout)), out_cbom, out_report)


@app.command("import")
def import_(
    cboms: Annotated[
        list[Path],
        typer.Argument(exists=True, dir_okay=False, help="CycloneDX JSON files to read."),
    ],
    domains: Annotated[
        Optional[str], typer.Option("--domains", help="Comma-separated hosts to probe as well.")
    ] = None,
    out_report: OutReport = None,
    timeout: Timeout = DEFAULT_TIMEOUT,
) -> None:
    """Map CBOMs made by other tools, such as cdxgen or CBOMkit."""
    hosts = _hosts(domains) if domains is not None else []
    try:
        result = import_cboms(cboms)
    except CbomError as exc:
        raise typer.BadParameter(str(exc)) from exc
    if hosts:
        result = result.merge(scan_domains(hosts, timeout=timeout))
    _finish(result, None, out_report)


if __name__ == "__main__":
    app()
