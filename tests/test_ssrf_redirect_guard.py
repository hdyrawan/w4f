"""Redirect SSRF guard: the internal-address check must catch the lenient IPv4
shorthands the socket layer accepts (127.1, decimal, octal, hex), not only the
canonical form — otherwise a hostile redirect reaches a loopback service through
a shorthand that `ipaddress` alone rejects.
"""

from w4f.scanner import _is_internal_literal, _host_resolves_internal


def test_loopback_shorthands_are_internal():
    # every one of these connects to 127.0.0.1 via inet_aton/getaddrinfo
    for h in ["127.0.0.1", "127.1", "2130706433", "0x7f.1", "017700000001",
              "0177.0.0.1", "::1", "[::1]"]:
        assert _is_internal_literal(h), h


def test_private_and_reserved_literals_are_internal():
    for h in ["10.0.0.5", "192.168.1.1", "169.254.1.1", "172.16.0.1",
              "0.0.0.0", "localhost", "foo.localhost"]:
        assert _is_internal_literal(h), h


def test_public_hosts_are_not_internal():
    for h in ["8.8.8.8", "1.1.1.1", "example.com", "93.184.216.34"]:
        assert not _is_internal_literal(h), h
        assert not _host_resolves_internal(h) or h == "example.com", h


def test_resolving_guard_catches_literal_shorthand():
    assert _host_resolves_internal("127.1")
    assert _host_resolves_internal("localhost")
    assert not _host_resolves_internal("8.8.8.8")
