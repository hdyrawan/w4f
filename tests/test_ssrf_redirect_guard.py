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


WRAPPED = {                                   # transition form -> carries this IPv4
    "::ffff:{}": "mapped", "::{}": "compatible", "64:ff9b::{}": "nat64"}


def _v6_forms(v4):
    a, b, c, d = (int(x) for x in v4.split("."))
    flipped = ".".join(str(255 - x) for x in (a, b, c, d))
    yield from (form.format(v4) for form in WRAPPED)
    yield f"2002:{a:02x}{b:02x}:{c:02x}{d:02x}::1"                    # 6to4
    yield f"2001:0:808:808::{flipped}"                               # Teredo client


def test_internal_ipv4_wrapped_in_ipv6_is_internal():
    for v4 in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "168.63.129.16"):
        for h in _v6_forms(v4):
            assert _is_internal_literal(h), h
    assert _is_internal_literal("2001:0:a00:1::f7f7:f7f7")           # Teredo server


def test_public_ipv4_wrapped_in_ipv6_is_not_internal():
    for h in _v6_forms("8.8.4.4"):
        assert not _is_internal_literal(h), h


def test_internal_ranges_do_not_depend_on_the_python_version(monkeypatch):
    """ipaddress has changed its mind about several of these between releases."""
    import ipaddress
    for cls in (ipaddress.IPv4Address, ipaddress.IPv6Address):
        for name in ("is_private", "is_global", "is_reserved"):
            monkeypatch.setattr(cls, name, property(lambda self: 1 / 0))
    for h in ("fec0::1", "fe80::1", "fd00::1", "ff02::1", "::", "::1", "2001:db8::1",
              "3fff::1", "64:ff9b:1::a00:1", "5f00::1", "168.63.129.16", "192.0.0.192",
              "198.18.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "203.0.113.5"):
        assert _is_internal_literal(h), h
    for h in ("8.8.8.8", "168.63.129.17", "2606:4700::1", "2a00:1450::1"):
        assert not _is_internal_literal(h), h


def test_redirect_to_a_wrapped_internal_address_is_refused(monkeypatch):
    """Both uses of the guard: the check on a Location, and the one at connect."""
    import pytest
    from w4f import scanner
    for h in ("2002:a00:1::1", "fec0::1", "168.63.129.16"):
        assert _host_resolves_internal(h)

        def boom(*a, **kw):
            raise AssertionError("socket opened")
        with monkeypatch.context() as m:
            m.setattr(scanner.socket, "socket", boom)
            with pytest.raises(OSError, match="internal address refused"):
                scanner._connect((h, 443), 1.0, public_only=True)
            out = scanner.fetch_at("www.example.com", 443, h, 443)
            assert out["error_kind"] == "internal-refused"
