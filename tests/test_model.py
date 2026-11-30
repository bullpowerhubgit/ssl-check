from datetime import UTC, datetime, timedelta

import pytest

from ssl_check.model import (
    EXIT_CRITICAL,
    EXIT_OK,
    EXIT_UNKNOWN,
    EXIT_WARNING,
    CertInfo,
    Status,
    Thresholds,
    classify,
    exit_code_for,
)

T = Thresholds(warn_days=30, critical_days=7)


@pytest.mark.parametrize(
    "days, verified, expected",
    [
        (365, True, Status.OK),
        (31, True, Status.OK),
        (30, True, Status.WARNING),
        (8, True, Status.WARNING),
        (7, True, Status.CRITICAL),
        (0, True, Status.CRITICAL),
        (-1, True, Status.EXPIRED),
        (-1, False, Status.EXPIRED),
        (365, False, Status.INVALID),
    ],
)
def test_classify(days, verified, expected):
    assert classify(days, verified, T) is expected


def test_thresholds_validation():
    with pytest.raises(ValueError):
        Thresholds(warn_days=5, critical_days=10)
    with pytest.raises(ValueError):
        Thresholds(warn_days=-1, critical_days=0)


def test_days_remaining_rounds_down_and_goes_negative():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    cert = CertInfo("CN=a", "CN=b", "1", now, now + timedelta(days=10, hours=23), ())
    assert cert.days_remaining(now) == 10
    expired = CertInfo("CN=a", "CN=b", "1", now, now - timedelta(hours=1), ())
    assert expired.days_remaining(now) == -1


@pytest.mark.parametrize(
    "statuses, code",
    [
        ([Status.OK], EXIT_OK),
        ([Status.OK, Status.WARNING], EXIT_WARNING),
        ([Status.WARNING, Status.ERROR], EXIT_UNKNOWN),
        ([Status.ERROR, Status.CRITICAL, Status.OK], EXIT_CRITICAL),
        ([Status.INVALID], EXIT_CRITICAL),
        ([Status.EXPIRED], EXIT_CRITICAL),
        ([], EXIT_OK),
    ],
)
def test_exit_code_aggregation(statuses, code):
    assert exit_code_for(statuses) == code
