"""Kommandozeilen-Schnittstelle."""

from __future__ import annotations

import os
import sys

import click

from . import __version__
from .checker import check_many
from .model import EXIT_USAGE, Thresholds, exit_code_for
from .render import render_jsonl, render_text

EPILOG = """\b
Exit-Codes:
  0  alle Zertifikate OK
  1  mindestens eine Warnung (≤ --warn Tage)
  2  kritisch: ≤ --critical Tage, abgelaufen oder ungültig
  3  unbekannt: Verbindungs-/DNS-Fehler
  64 Aufruffehler

\b
Beispiele:
  ssl-check example.com
  ssl-check example.com github.com:443 https://mail.example.org
  cat domains.txt | ssl-check --format jsonl > report.jsonl
"""


def _read_stdin_targets(stream) -> list[str]:
    targets = []
    for line in stream:
        line = line.split("#", 1)[0].strip()
        if line:
            targets.append(line)
    return targets


def _use_color(stream, no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return stream.isatty()


@click.command(
    epilog=EPILOG,
    context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100},
)
@click.argument("targets", nargs=-1, metavar="[DOMAIN]...")
@click.option(
    "-w", "--warn", "warn_days", type=click.IntRange(min=0), default=30, show_default=True,
    envvar="SSL_CHECK_WARN_DAYS", help="Warnung ab so vielen verbleibenden Tagen.",
)
@click.option(
    "-c", "--critical", "critical_days", type=click.IntRange(min=0), default=7, show_default=True,
    envvar="SSL_CHECK_CRITICAL_DAYS", help="Kritisch ab so vielen verbleibenden Tagen.",
)
@click.option(
    "-t", "--timeout", type=click.FloatRange(min=0.1), default=10.0, show_default=True,
    envvar="SSL_CHECK_TIMEOUT", help="Timeout pro Verbindung in Sekunden.",
)
@click.option(
    "-f", "--format", "fmt", type=click.Choice(["auto", "text", "jsonl"]), default="auto",
    show_default=True, help="auto = text im Terminal, jsonl in Pipes/Dateien.",
)
@click.option(
    "--cafile", type=click.Path(exists=True, dir_okay=False),
    envvar="SSL_CHECK_CAFILE", help="Eigene CA-Datei (PEM) statt System-Trust-Store.",
)
@click.option(
    "--workers", type=click.IntRange(min=1, max=64), default=8, show_default=True,
    help="Parallele Prüfungen.",
)
@click.option("--no-color", is_flag=True, help="Farben abschalten (auch via NO_COLOR).")
@click.option("-q", "--quiet", is_flag=True, help="Keine Statuszeilen auf stderr (nur jsonl).")
@click.version_option(__version__, "-V", "--version", prog_name="ssl-check")
def cli(targets, warn_days, critical_days, timeout, fmt, cafile, workers, no_color, quiet):
    """Prüft das SSL/TLS-Zertifikat jeder DOMAIN und zeigt die Restlaufzeit farbig an.

    DOMAIN darf `host`, `host:port` oder eine URL sein. Ohne DOMAIN (oder mit `-`)
    werden Domains zeilenweise von stdin gelesen; `#` leitet Kommentare ein.
    """
    stdin = sys.stdin
    if not targets or targets == ("-",):
        if stdin.isatty():
            raise click.UsageError("Keine Domain angegeben (Argument oder stdin).")
        targets = _read_stdin_targets(stdin)
        if not targets:
            raise click.UsageError("stdin enthielt keine Domains.")
    elif "-" in targets:
        raise click.UsageError("'-' (stdin) kann nicht mit weiteren Domains kombiniert werden.")

    if critical_days > warn_days:
        raise click.BadParameter(
            f"--critical ({critical_days}) darf nicht größer als --warn ({warn_days}) sein.",
            param_hint="--critical",
        )
    thresholds = Thresholds(warn_days=warn_days, critical_days=critical_days)

    stdout = sys.stdout
    stderr = sys.stderr
    if fmt == "auto":
        fmt = "text" if stdout.isatty() else "jsonl"

    out_color = _use_color(stdout, no_color)
    err_color = _use_color(stderr, no_color)

    results = check_many(targets, thresholds, timeout=timeout, cafile=cafile, workers=workers)
    for result in results:
        if fmt == "jsonl":
            click.echo(render_jsonl(result), file=stdout)
            if not quiet:
                click.echo(render_text(result, err_color), file=stderr, color=err_color)
        else:
            click.echo(render_text(result, out_color), file=stdout, color=out_color)
        stdout.flush()

    click.get_current_context().exit(exit_code_for([r.status for r in results]))


def main(argv: list[str] | None = None) -> int:
    try:
        rv = cli.main(args=argv, prog_name="ssl-check", standalone_mode=False)
    except click.UsageError as exc:  # inkl. BadParameter
        exc.show()
        return EXIT_USAGE
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    except click.Abort:
        click.echo("Abgebrochen.", err=True)
        return 130
    return rv if isinstance(rv, int) else 0


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
