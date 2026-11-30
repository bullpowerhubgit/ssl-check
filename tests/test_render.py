import json
from datetime import datetime, timedelta, timezone

from ssl_check.model import CertInfo, CheckResult, Status
from ssl_check.render import render_jsonl, render_text

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
CERT = CertInfo(
    subject="CN=example.com",
    issuer="CN=R11,O=Let's Encrypt,C=US",
    serial="ABC",
    not_before=NOW - timedelta(days=10),
    not_after=NOW + timedelta(days=42),
    san=("example.com", "www.example.com"),
)


def _result(status=Status.OK, days=42, verified=True, **kw):
    return CheckResult(
        target="example.com", host="example.com", port=443, status=status,
        checked_at=NOW, cert=CERT, days_remaining=days, verified=verified, **kw,
    )


def test_jsonl_is_single_line_with_all_fields():
    line = render_jsonl(_result())
    assert "\n" not in line
    data = json.loads(line)
    assert data["status"] == "ok"
    assert data["days_remaining"] == 42
    assert data["not_after"] == "2027-01-11T12:00:00Z"
    assert data["san"] == ["example.com", "www.example.com"]
    assert data["checked_at"] == "2026-11-30T12:00:00Z"
    assert data["verified"] is True and data["error"] is None


def test_jsonl_for_error():
    r = CheckResult(target="x", host="x", port=443, status=Status.ERROR, checked_at=NOW, error="DNS")
    data = json.loads(render_jsonl(r))
    assert data["status"] == "error" and data["days_remaining"] is None and data["san"] == []


def test_text_plain_contains_days_and_issuer():
    text = render_text(_result(), color=False)
    assert "\x1b[" not in text
    assert text.startswith("OK")
    assert "example.com:443" in text and "42 Tage" in text and "bis 2027-01-11" in text
    assert "Let's Encrypt" in text  # Organisation des Ausstellers bevorzugt


def test_text_colors():
    assert "\x1b[32m" in render_text(_result(), color=True)  # grün
    assert "\x1b[33m" in render_text(_result(Status.WARNING, 20), color=True)  # gelb
    assert "\x1b[31m" in render_text(_result(Status.CRITICAL, 3), color=True)  # rot


def test_text_expired_and_invalid():
    assert "seit 3 Tagen" in render_text(_result(Status.EXPIRED, -3), color=False)
    assert "seit 1 Tag" in render_text(_result(Status.EXPIRED, -1), color=False)
    inv = render_text(_result(Status.INVALID, 42, verified=False, verify_error="self-signed certificate"), color=False)
    assert "UNGÜLTIG" in inv and "self-signed certificate" in inv


def test_text_error():
    r = CheckResult(target="nope", host="nope", port=443, status=Status.ERROR, checked_at=NOW, error="Zeitüberschreitung")
    assert render_text(r, color=False).startswith("FEHLER") and "Zeitüberschreitung" in render_text(r, color=False)


def test_issuer_name_handles_escaped_commas_and_fallback():
    from ssl_check.render import _issuer_name

    assert _issuer_name(r"CN=Foo CA,O=Acme\, Inc.,C=DE") == "Acme, Inc."
    assert _issuer_name("CN=Only CN") == "Only CN"
