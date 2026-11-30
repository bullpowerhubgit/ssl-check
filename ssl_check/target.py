"""Normalisierung von Benutzereingaben zu (host, port)."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_PORT = 443


class TargetError(ValueError):
    """Eingabe lässt sich nicht als Host[:Port] interpretieren."""


@dataclass(frozen=True)
class Target:
    raw: str
    host: str
    port: int

    @property
    def label(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


def parse_target(raw: str, default_port: int = DEFAULT_PORT) -> Target:
    """Akzeptiert `example.com`, `example.com:8443`, `https://example.com/pfad`, `[::1]:443`."""
    text = raw.strip()
    if not text:
        raise TargetError("leere Eingabe")

    candidate = text if "://" in text else f"//{text}"
    try:
        parts = urlsplit(candidate)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise TargetError(f"ungültige Eingabe '{raw}': {exc}") from exc

    if not host:
        raise TargetError(f"kein Hostname in '{raw}'")
    if any(ch.isspace() for ch in host):
        raise TargetError(f"ungültiger Hostname in '{raw}'")

    host = host.rstrip(".").lower()
    if port is None:
        port = default_port
    if not 1 <= port <= 65535:
        raise TargetError(f"Port außerhalb 1–65535 in '{raw}'")

    return Target(raw=text, host=host, port=port)
