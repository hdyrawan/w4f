"""HTTPS (type 65) DNS record probe + ECH observation (RFC 9460). Offline:
the ECHConfigList is synthesised, the resolver is mocked. Observation only —
no attribution is asserted (this layer feeds none)."""

import base64
import struct

import pytest

import w4f.scanner as sc
from w4f.attribution import https_rr_summary


def _ech_config_list(public_name: str) -> str:
    """Build a minimal valid ECHConfigList (version 0xfe0d) base64 string."""
    pk = b"\x00" * 32
    suites = b"\x00\x01\x00\x01"                      # one HPKE cipher suite
    contents = (
        b"\x00"                                       # config_id
        + b"\x00\x20"                                 # kem_id
        + struct.pack("!H", len(pk)) + pk             # public_key
        + struct.pack("!H", len(suites)) + suites     # cipher_suites
        + b"\x00"                                      # maximum_name_length
        + bytes([len(public_name)]) + public_name.encode()  # public_name
        + b"\x00\x00"                                  # extensions
    )
    cfg = struct.pack("!HH", 0xfe0d, len(contents)) + contents
    lst = struct.pack("!H", len(cfg)) + cfg
    return base64.b64encode(lst).decode()


def test_parse_ech_public_name():
    b64 = _ech_config_list("cloudflare-ech.com")
    assert sc._parse_ech_public_name(b64) == "cloudflare-ech.com"


def test_parse_ech_public_name_never_raises():
    for bad in ("", "not-base64!!!", base64.b64encode(b"\x00\x01").decode()):
        assert sc._parse_ech_public_name(bad) is None


class _FakeRR:
    def __init__(self, text):
        self._t = text

    def to_text(self):
        return self._t


@pytest.mark.skipif(not sc.HAVE_DNS, reason="needs dnspython")
def test_query_https_rr_parses_record(monkeypatch):
    b64 = _ech_config_list("cloudflare-ech.com")
    text = (f'1 . alpn="h3,h2" ipv4hint="104.16.1.1,104.16.2.2" '
            f'ipv6hint="2606:4700::1" ech="{b64}"')
    monkeypatch.setattr(sc, "HAVE_DNS", True)
    monkeypatch.setattr(sc._DNS.resolver, "resolve",
                        lambda *a, **k: [_FakeRR(text)])
    out = sc._query_https_rr("example.com")
    assert out["alpn"] == ["h3", "h2"]
    assert out["ipv4hint"] == ["104.16.1.1", "104.16.2.2"]
    assert out["ipv6hint"] == ["2606:4700::1"]
    assert out["ech"] is True
    assert out["ech_public_name"] == "cloudflare-ech.com"


@pytest.mark.skipif(not sc.HAVE_DNS, reason="needs dnspython")
def test_query_https_rr_none_when_no_record(monkeypatch):
    monkeypatch.setattr(sc, "HAVE_DNS", True)

    def boom(*a, **k):
        raise Exception("NoAnswer")

    monkeypatch.setattr(sc._DNS.resolver, "resolve", boom)
    assert sc._query_https_rr("example.com") is None


def test_query_https_rr_none_without_dnspython(monkeypatch):
    monkeypatch.setattr(sc, "HAVE_DNS", False)
    assert sc._query_https_rr("example.com") is None


def test_summary_formatting():
    r = {"https": {"alpn": ["h3", "h2"], "ipv4hint": ["104.16.1.1"],
                   "ipv6hint": [], "ech": True,
                   "ech_public_name": "cloudflare-ech.com"}}
    s = https_rr_summary(r)
    assert "h3,h2" in s and "ECH(cloudflare-ech.com)" in s and "hint 104.16.1.1" in s
    assert https_rr_summary({}) == ""
    assert https_rr_summary({"https": {"ech": True, "ech_public_name": None}}) == "ECH"


@pytest.mark.skipif(not sc.HAVE_DNS, reason="needs dnspython")
def test_query_https_rr_sanitises_hostile_values(monkeypatch):
    # a hostile HTTPS RR: ANSI escape in alpn, garbage mixed into the hints
    text = ('1 . alpn="\x1b[31mevil,h2" '
            'ipv4hint="104.16.1.1,not-an-ip,2606:4700::1" '
            'ipv6hint="2606:4700::1,junk"')
    monkeypatch.setattr(sc, "HAVE_DNS", True)
    monkeypatch.setattr(sc._DNS.resolver, "resolve",
                        lambda *a, **k: [_FakeRR(text)])
    out = sc._query_https_rr("example.com")
    assert all("\x1b" not in a for a in out["alpn"])          # ESC stripped
    assert out["ipv4hint"] == ["104.16.1.1"]                   # non-v4 / garbage dropped
    assert out["ipv6hint"] == ["2606:4700::1"]                 # garbage dropped


@pytest.mark.skipif(not sc.HAVE_DNS, reason="needs dnspython")
def test_ech_public_name_control_chars_stripped(monkeypatch):
    # a public_name carrying a control byte must not reach output raw
    pn = "evil\x1b[0m.example"
    b64 = _ech_config_list(pn)
    text = f'1 . ech="{b64}"'
    monkeypatch.setattr(sc, "HAVE_DNS", True)
    monkeypatch.setattr(sc._DNS.resolver, "resolve",
                        lambda *a, **k: [_FakeRR(text)])
    out = sc._query_https_rr("example.com")
    assert out["ech"] is True
    assert "\x1b" not in (out["ech_public_name"] or "")
