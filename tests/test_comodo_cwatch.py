"""Comodo cWatch / Comodo WAF (CWAF): a ModSecurity-based WAF whose
SecServerSignature stamps Server: CWAF (or "Protected by COMODO WAF") in front of
the origin — identified passively by that vendor-specific header."""

from w4f.scanner import fingerprint
from w4f.attribution import attribute


def _r(headers=None):
    return {"cname": [], "ips": [], "tls": {"http": {
        "headers": headers or {}, "set-cookie-list": []}}}


def _has(result):
    return any(m["vendor"] == "comodo-cwatch" for m in fingerprint(result))


def test_server_cwaf_matches():
    assert _has(_r(headers={"server": "CWAF"}))


def test_server_comodo_waf_phrase_matches():
    assert _has(_r(headers={"server": "Protected by COMODO WAF"}))


def test_x_generator_cwaf_matches():
    assert _has(_r(headers={"x-generator": "CWAF"}))


def test_cwaf_attributes_as_edge():
    # CWAF headers alone must attribute as an edge WAF (role check, no origin in fixture).
    r = _r(headers={"server": "CWAF", "x-generator": "CWAF"})
    a = attribute(dict(r, verdict=fingerprint(r)))
    assert a["state"] == "ATTRIBUTED" and a["vendor"] == "comodo-cwatch" and a["role"] == "edge"


def test_unrelated_servers_do_not_match():
    for srv in ("Apache", "nginx/1.18.0 (Ubuntu)", "cloudflare",
                "Microsoft-IIS/10.0", "cwafscanner"):
        assert not _has(_r(headers={"server": srv})), srv
    # x-generator naming a CMS must not match (only exact CWAF)
    assert not _has(_r(headers={"x-generator": "Drupal 10 (https://www.drupal.org)"}))
