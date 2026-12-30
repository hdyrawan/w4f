"""Passive certificate-coverage check (cert_mismatch)."""

import pytest

from w4f import report
from w4f.scanner import cert_covers_host, fingerprint


def _cert(san="", subject=""):
    return {"san": san, "subject": subject}


@pytest.mark.parametrize("host,san,expected", [
    ("www.example.com", "www.example.com", True),
    ("www.example.com", "example.com, *.example.com", True),      # wildcard
    ("example.com", "example.com, *.example.com", True),           # exact (bare)
    ("example.com", "*.example.com", False),                       # wildcard != bare
    ("a.b.example.com", "*.example.com", False),                   # one label only
    ("attacker.example", "example.com, *.example.com", False),
    ("WWW.EXAMPLE.COM", "www.example.com", True),                  # case-insensitive
    ("api.example.com", "*.example.com.attacker.example", False),          # not a suffix match
])
def test_coverage_matching(host, san, expected):
    assert cert_covers_host(host, _cert(san=san)) is expected


def test_unicode_host_matches_punycode_san():
    assert cert_covers_host("m\u00fcnchen.example",
                            _cert(san="xn--mnchen-3ya.example")) is True
    assert cert_covers_host("m\u00fcnchen.example", _cert(san="other.example")) is False


def test_cn_fallback_when_no_san():
    assert cert_covers_host("example.com", _cert(subject="commonName=example.com")) is True
    assert cert_covers_host("other.example", _cert(subject="CN=example.com")) is False


@pytest.mark.parametrize("host,cert", [
    ("203.0.113.9", {"san": "example.com"}),   # IP literal -> undecidable
    ("sub.example", {"san": "", "subject": ""}),     # no names -> undecidable
    ("sub.example", {}),                             # no cert fields
])
def test_undecidable_returns_none(host, cert):
    assert cert_covers_host(host, cert) is None


def test_no_mismatch_when_covered_or_wildcard():
    assert cert_covers_host("api.bank.example", _cert(san="*.bank.example")) is True


def _host(host, san):
    r = {"host": host, "hostport": host + ":443", "port": 443, "ips": ["203.0.113.9"],
         "cname": [], "ptr": [], "error": None,
         "cert_mismatch": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "cert": _cert(san=san),
                 "http": {"status": "HTTP/1.1 200 OK", "headers": {"server": "nginx"},
                          "set-cookie-list": []}}}
    if cert_covers_host(host, r["tls"]["cert"]) is False:
        r["cert_mismatch"] = {"host": host, "presented_for": [san]}
    else:
        r.pop("cert_mismatch")
    r["verdict"] = fingerprint(r)
    return r


def test_report_surfaces_mismatch():
    r = _host("www.example.com", "default.example.net")
    assert r.get("cert_mismatch")
    assert "CERT-MISMATCH" in [t for t, _ in report._flag_tokens(r)]
    assert report.needs_detail_block(r)
    assert "does NOT cover" in report.fmt_block(r)
    assert "w4f/cert-mismatch" in report.sarif_doc([r])


def test_report_silent_when_covered():
    r = _host("www.example.com", "www.example.com")
    assert not r.get("cert_mismatch")
    assert "CERT-MISMATCH" not in [t for t, _ in report._flag_tokens(r)]
    assert "w4f/cert-mismatch" not in report.sarif_doc([r])
