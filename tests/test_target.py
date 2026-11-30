import pytest

from ssl_check.target import TargetError, parse_target


@pytest.mark.parametrize(
    "raw, host, port",
    [
        ("example.com", "example.com", 443),
        ("  Example.COM.  ", "example.com", 443),
        ("example.com:8443", "example.com", 8443),
        ("https://example.com/pfad?x=1", "example.com", 443),
        ("https://example.com:9443/", "example.com", 9443),
        ("[::1]:8443", "::1", 8443),
        ("[2001:db8::1]", "2001:db8::1", 443),
        ("127.0.0.1:443", "127.0.0.1", 443),
        ("münchen.de", "münchen.de", 443),
    ],
)
def test_parse_valid(raw, host, port):
    t = parse_target(raw)
    assert (t.host, t.port) == (host, port)


def test_label_wraps_ipv6():
    assert parse_target("[::1]:8443").label == "[::1]:8443"
    assert parse_target("example.com").label == "example.com:443"


@pytest.mark.parametrize("raw", ["", "   ", "example.com:99999", "example.com:abc", "https://", ":443"])
def test_parse_invalid(raw):
    with pytest.raises(TargetError):
        parse_target(raw)
