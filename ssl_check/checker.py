"""Orchestrierung: Eingabe → Zertifikat → bewertetes Ergebnis."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .fetcher import FetchError, FetchResult, fetch_certificate
from .model import CheckResult, Status, Thresholds, classify, parse_der_certificate
from .target import TargetError, parse_target

Fetcher = Callable[[str, int, float, "str | None"], FetchResult]
Clock = Callable[[], datetime]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def check_target(
    raw: str,
    thresholds: Thresholds,
    timeout: float = 10.0,
    cafile: str | None = None,
    fetcher: Fetcher = fetch_certificate,
    clock: Clock = _utcnow,
) -> CheckResult:
    now = clock()
    try:
        target = parse_target(raw)
    except TargetError as exc:
        return CheckResult(
            target=raw.strip(), host="", port=0, status=Status.ERROR, checked_at=now, error=str(exc)
        )

    base = dict(target=target.raw, host=target.host, port=target.port, checked_at=now)
    try:
        fetched = fetcher(target.host, target.port, timeout, cafile)
        cert = parse_der_certificate(fetched.der)
    except FetchError as exc:
        return CheckResult(status=Status.ERROR, error=str(exc), **base)
    except ValueError as exc:
        return CheckResult(status=Status.ERROR, error=f"Zertifikat nicht lesbar: {exc}", **base)

    days = cert.days_remaining(now)
    return CheckResult(
        status=classify(days, fetched.verified, thresholds),
        cert=cert,
        days_remaining=days,
        verified=fetched.verified,
        verify_error=fetched.verify_error,
        **base,
    )


def check_many(
    raws: Iterable[str],
    thresholds: Thresholds,
    timeout: float = 10.0,
    cafile: str | None = None,
    workers: int = 8,
    fetcher: Fetcher = fetch_certificate,
    clock: Clock = _utcnow,
) -> Iterable[CheckResult]:
    """Prüft parallel, liefert Ergebnisse in Eingabereihenfolge."""
    items = list(raws)
    if not items:
        return iter(())
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(items)))) as pool:
        futures = [
            pool.submit(check_target, raw, thresholds, timeout, cafile, fetcher, clock)
            for raw in items
        ]
        return [f.result() for f in futures]
