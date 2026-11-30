"""TLS-Verbindung aufbauen und das Server-Zertifikat (DER) abholen."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass


class FetchError(Exception):
    """Verbindung oder Handshake nicht möglich (DNS, Timeout, Refused, kein TLS …)."""


@dataclass(frozen=True)
class FetchResult:
    der: bytes
    verified: bool
    verify_error: str | None = None


def build_verified_context(cafile: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cafile)
    if cafile is None and ctx.cert_store_stats().get("x509_ca", 0) == 0:
        # python.org-Builds auf macOS haben ohne "Install Certificates" keinen CA-Store.
        try:
            import certifi

            ctx.load_verify_locations(cafile=certifi.where())
        except ImportError:  # pragma: no cover - certifi ist Abhängigkeit
            pass
    return ctx


def build_unverified_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _handshake(host: str, port: int, timeout: float, ctx: ssl.SSLContext) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise FetchError("Server hat kein Zertifikat geliefert")
    return der


def _describe(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return exc.verify_message or str(exc)
    if isinstance(exc, socket.gaierror):
        return f"DNS-Auflösung fehlgeschlagen: {exc.strerror or exc}"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "Zeitüberschreitung"
    if isinstance(exc, ConnectionRefusedError):
        return "Verbindung abgelehnt"
    if isinstance(exc, ssl.SSLError):
        return f"TLS-Fehler: {exc.reason or exc}"
    if isinstance(exc, OSError):
        return exc.strerror or str(exc)
    return str(exc)


def fetch_certificate(
    host: str, port: int, timeout: float = 10.0, cafile: str | None = None
) -> FetchResult:
    """Holt das Zertifikat. Bei Verifikationsfehler wird es ohne Prüfung ausgelesen."""
    try:
        der = _handshake(host, port, timeout, build_verified_context(cafile))
        return FetchResult(der=der, verified=True)
    except ssl.SSLCertVerificationError as exc:
        verify_error = _describe(exc)
    except FetchError:
        raise
    except (OSError, ssl.SSLError) as exc:
        raise FetchError(_describe(exc)) from exc

    try:
        der = _handshake(host, port, timeout, build_unverified_context())
    except FetchError:
        raise
    except (OSError, ssl.SSLError) as exc:
        raise FetchError(_describe(exc)) from exc
    return FetchResult(der=der, verified=False, verify_error=verify_error)
