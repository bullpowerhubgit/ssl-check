"""Datenmodell, Zertifikats-Parsing und Klassifizierung."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from cryptography import x509


class Status(str, Enum):
    OK = "ok"
    WARNING = "warning"
    CRITICAL = "critical"
    EXPIRED = "expired"
    INVALID = "invalid"
    ERROR = "error"


EXIT_OK = 0
EXIT_WARNING = 1
EXIT_CRITICAL = 2
EXIT_UNKNOWN = 3
EXIT_USAGE = 64

_EXIT_BY_STATUS = {
    Status.OK: EXIT_OK,
    Status.WARNING: EXIT_WARNING,
    Status.CRITICAL: EXIT_CRITICAL,
    Status.EXPIRED: EXIT_CRITICAL,
    Status.INVALID: EXIT_CRITICAL,
    Status.ERROR: EXIT_UNKNOWN,
}

# Priorität bei mehreren Ergebnissen: CRITICAL > UNKNOWN > WARNING > OK
_EXIT_PRIORITY = [EXIT_CRITICAL, EXIT_UNKNOWN, EXIT_WARNING, EXIT_OK]


@dataclass(frozen=True)
class Thresholds:
    warn_days: int = 30
    critical_days: int = 7

    def __post_init__(self) -> None:
        if self.warn_days < 0 or self.critical_days < 0:
            raise ValueError("Schwellwerte dürfen nicht negativ sein")
        if self.critical_days > self.warn_days:
            raise ValueError("critical darf nicht größer als warn sein")


@dataclass(frozen=True)
class CertInfo:
    subject: str
    issuer: str
    serial: str
    not_before: datetime
    not_after: datetime
    san: tuple[str, ...]

    def days_remaining(self, now: datetime) -> int:
        """Ganze verbleibende Tage (abgerundet); negativ bei abgelaufenem Zertifikat."""
        return math.floor((self.not_after - now).total_seconds() / 86400)


@dataclass
class CheckResult:
    target: str
    host: str
    port: int
    status: Status
    checked_at: datetime
    cert: CertInfo | None = None
    days_remaining: int | None = None
    verified: bool | None = None
    verify_error: str | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        cert = self.cert
        return {
            "target": self.target,
            "host": self.host,
            "port": self.port,
            "status": self.status.value,
            "days_remaining": self.days_remaining,
            "not_before": _iso(cert.not_before) if cert else None,
            "not_after": _iso(cert.not_after) if cert else None,
            "subject": cert.subject if cert else None,
            "issuer": cert.issuer if cert else None,
            "san": list(cert.san) if cert else [],
            "serial": cert.serial if cert else None,
            "verified": self.verified,
            "verify_error": self.verify_error,
            "error": self.error,
            "checked_at": _iso(self.checked_at),
        }


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_der_certificate(der: bytes) -> CertInfo:
    cert = x509.load_der_x509_certificate(der)
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san = tuple(
            [*san_ext.get_values_for_type(x509.DNSName)]
            + [str(ip) for ip in san_ext.get_values_for_type(x509.IPAddress)]
        )
    except x509.ExtensionNotFound:
        san = ()
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=format(cert.serial_number, "X"),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        san=san,
    )


def classify(days_remaining: int, verified: bool, thresholds: Thresholds) -> Status:
    if days_remaining < 0:
        return Status.EXPIRED
    if not verified:
        return Status.INVALID
    if days_remaining <= thresholds.critical_days:
        return Status.CRITICAL
    if days_remaining <= thresholds.warn_days:
        return Status.WARNING
    return Status.OK


def exit_code_for(statuses: list[Status]) -> int:
    codes = {_EXIT_BY_STATUS[s] for s in statuses}
    for code in _EXIT_PRIORITY:
        if code in codes:
            return code
    return EXIT_OK
