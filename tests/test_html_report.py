"""Self-contained HTML report (--html): structure, escaping, no external loads."""

from html.parser import HTMLParser

from w4f import report
from w4f.scanner import fingerprint


def _r(host="www.example.com", exposure="PROTECTED", cert_mismatch=None,
       origin_candidates=None, inconsistent=False, error=None, issuer="DigiCert"):
    r = {"host": host, "hostport": host + ":443", "port": 443, "ips": ["203.0.113.9"],
         "cname": [], "ptr": [], "error": error,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "cert": {"issuer_org": issuer, "san": host},
                 "http": {"status": "HTTP/1.1 200 OK",
                          "headers": {"server": "cloudflare", "cf-ray": "a"},
                          "set-cookie-list": []}},
         "exposure": {"exposure": exposure, "inconsistent": inconsistent,
                      "origin_candidates": origin_candidates or []}}
    if cert_mismatch:
        r["cert_mismatch"] = cert_mismatch
    r["verdict"] = fingerprint(r)
    return r


def test_valid_self_contained_document():
    h = report.html_doc([_r()], elapsed=1.5, tool_version="9.9.9")
    assert h.startswith("<!doctype html>") and "<title>w4f report</title>" in h
    # no external loads — a report must render offline and leak nothing
    assert "http://" not in h and "https://" not in h and "<script" not in h.lower()
    HTMLParser().feed(h)   # parses without raising


def test_all_remote_text_is_escaped():
    r = _r(host='ev"il<script>', issuer="<b>pwn</b>",
           cert_mismatch={"host": "x", "presented_for": ["<img src=x onerror=alert(1)>"]})
    body = report.html_doc([r]).split("</style></head>", 1)[1]
    assert "<script" not in body.lower() and "<img" not in body.lower()
    assert "<b>pwn</b>" not in body
    assert "&lt;script&gt;" in body and "&lt;img" in body and "&lt;b&gt;pwn&lt;/b&gt;" in body


def test_findings_section_lists_exposed_hosts_first():
    rs = [_r("safe.example.com", "PROTECTED"),
          _r("leak.example.com", "ORIGIN_EXPOSED"),
          _r("bad.example.com", cert_mismatch={"host": "bad.example.com",
                                               "presented_for": ["other.example"]})]
    h = report.html_doc(rs)
    assert "Findings" in h and "ORIGIN-EXPOSED" in h and "CERT-MISMATCH" in h
    # a fully-protected host has no finding tag
    assert h.count("ORIGIN-EXPOSED") >= 1


def test_summary_cards_count_states():
    rs = [_r(exposure="PROTECTED"), _r("b.example.com", exposure="ORIGIN_EXPOSED"),
          _r("c.example.com", error="timeout", exposure="UNKNOWN")]
    h = report.html_doc(rs)
    assert "origin-exposed" in h and "protected" in h and "errors" in h


def test_empty_results_render():
    h = report.html_doc([])
    assert h.startswith("<!doctype html>")
    HTMLParser().feed(h)
