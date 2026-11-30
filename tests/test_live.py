"""Optionaler Live-Test gegen echte Domains: `pytest -m live`."""

import pytest

from ssl_check.checker import check_target
from ssl_check.model import Status, Thresholds


@pytest.mark.live
def test_real_domain():
    r = check_target("github.com", Thresholds(30, 7), timeout=10)
    assert r.status in (Status.OK, Status.WARNING), r
    assert r.verified is True and r.days_remaining > 0


@pytest.mark.live
def test_badssl_expired():
    r = check_target("expired.badssl.com", Thresholds(30, 7), timeout=10)
    assert r.status is Status.EXPIRED
