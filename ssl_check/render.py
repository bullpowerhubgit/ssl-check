"""Ausgabeformate: farbiger Text und JSONL."""

from __future__ import annotations

import json
import re

import click

from .model import CheckResult, Status

_COLOR = {
    Status.OK: "green",
    Status.WARNING: "yellow",
    Status.CRITICAL: "red",
    Status.EXPIRED: "red",
    Status.INVALID: "red",
    Status.ERROR: "magenta",
}

_LABEL = {
    Status.OK: "OK",
    Status.WARNING: "WARNUNG",
    Status.CRITICAL: "KRITISCH",
    Status.EXPIRED: "ABGELAUFEN",
    Status.INVALID: "UNGÜLTIG",
    Status.ERROR: "FEHLER",
}


def render_jsonl(result: CheckResult) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, separators=(",", ":"))


def _days_text(days: int) -> str:
    if days < 0:
        n = abs(days)
        return f"seit {n} Tag" if n == 1 else f"seit {n} Tagen"
    return "1 Tag" if days == 1 else f"{days} Tage"


def _issuer_name(issuer: str) -> str:
    """Kurzname des Ausstellers: Organisation (O), sonst Common Name (CN)."""
    attrs: dict[str, str] = {}
    for part in re.split(r"(?<!\\),", issuer):
        key, _, value = part.partition("=")
        attrs.setdefault(key.strip().upper(), value.strip().replace("\\,", ","))
    return attrs.get("O") or attrs.get("CN") or issuer


def render_text(result: CheckResult, color: bool) -> str:
    style = (lambda s, **kw: click.style(s, **kw)) if color else (lambda s, **kw: s)
    fg = _COLOR[result.status]
    label = style(f"{_LABEL[result.status]:<10}", fg=fg, bold=True)
    name = result.host and f"{result.host}:{result.port}" or result.target

    if result.status is Status.ERROR or result.cert is None:
        return f"{label} {name}  {style(result.error or 'unbekannter Fehler', fg=fg)}"

    days = style(_days_text(result.days_remaining), fg=fg, bold=True)
    details = f"bis {result.cert.not_after:%Y-%m-%d}, {_issuer_name(result.cert.issuer)}"
    line = f"{label} {name}  {days}  ({details})"
    if not result.verified and result.verify_error:
        line += "  " + style(f"⚠ {result.verify_error}", fg="red")
    return line
