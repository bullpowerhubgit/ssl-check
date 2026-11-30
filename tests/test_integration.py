"""Echte TLS-Handshakes gegen lokalen Server – deckt fetcher + checker + parser ab."""

import pytest

from ssl_check.checker import check_target
from ssl_check.fetcher import FetchError, fetch_certificate
from ssl_check.model import Status, Thresholds

from .conftest import make_ca

T = Thresholds(30, 7)


def test_valid_certificate(tls_server, pki):
    srv = tls_server(days_valid=90.5)
    r = check_target(f"127.0.0.1:{srv.port}", T, timeout=3, cafile=str(pki.pem_path))
    assert r.status is Status.OK, r
    assert r.verified is True and r.verify_error is None
    assert r.days_remaining == 90
    assert "localhost" in r.cert.san and "127.0.0.1" in r.cert.san
    assert "Test Root CA" in r.cert.issuer


def test_warning_and_critical(tls_server, pki):
    warn = tls_server(days_valid=20.5, tag="w")
    crit = tls_server(days_valid=3.5, tag="c")
    assert check_target(f"127.0.0.1:{warn.port}", T, 3, str(pki.pem_path)).status is Status.WARNING
    r = check_target(f"127.0.0.1:{crit.port}", T, 3, str(pki.pem_path))
    assert r.status is Status.CRITICAL and r.days_remaining == 3


def test_expired_certificate_is_still_read(tls_server, pki):
    srv = tls_server(days_valid=-5.5, days_ago_issued=100, tag="e")
    r = check_target(f"127.0.0.1:{srv.port}", T, 3, str(pki.pem_path))
    assert r.status is Status.EXPIRED
    assert r.days_remaining == -6
    assert r.verified is False and "expired" in r.verify_error


def test_untrusted_ca_is_invalid(tls_server, tmp_path):
    other_ca = make_ca(tmp_path, "Fremde CA")
    srv = tls_server(days_valid=200, ca=other_ca, tag="u")
    r = check_target(f"127.0.0.1:{srv.port}", T, 3)  # System-Trust-Store kennt die CA nicht
    assert r.status is Status.INVALID
    assert r.verified is False and r.verify_error
    assert r.days_remaining == 199 or r.days_remaining == 200


def test_connection_refused(free_port):
    with pytest.raises(FetchError, match="abgelehnt"):
        fetch_certificate("127.0.0.1", free_port, timeout=2)
    r = check_target(f"127.0.0.1:{free_port}", T, 2)
    assert r.status is Status.ERROR and r.cert is None


def test_dns_failure():
    r = check_target("does-not-exist.invalid", T, 3)
    assert r.status is Status.ERROR and "DNS" in r.error


def test_invalid_input_is_error_not_crash():
    r = check_target("example.com:99999", T, 1)
    assert r.status is Status.ERROR and "Port" in r.error
