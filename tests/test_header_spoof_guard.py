"""Spoof/misconfiguration guard: a header claiming a vendor whose COMPLETE edge
ranges (ranges_complete) do not contain the host is not an attribution.

Note on addresses: RFC-5737 documentation ranges (192.0.2/198.51.100/203.0.113)
are deliberately NOT globally routable, so `ipaddress.is_global` is False for
them and the guard (which only judges globally-routable IPs) never fires on
them. The guard's real-world input is a public VPS IP, so these tests use
45.33.0.1 — a real, globally-routable IP that is not in any vendor's range — as
the stand-in for "a real public IP that is not this vendor's edge". (8.8.8.8 was
used here until google-gfe gained Google's published ranges — 8.8.8.8 is Google.)
"""
import ipaddress

from w4f.attribution import attribute
from w4f.scanner import fingerprint

NOT_A_CDN_IP = "45.33.0.1"        # a real public IP in no vendor range (NOT Google)
#   (8.8.8.8 was used here but it is Google Public DNS, in google-gfe's range)
CF_IP = "104.18.0.10"             # inside Cloudflare's published 104.16.0.0/13
FASTLY_IP = "151.101.1.1"         # inside Fastly's 151.101.0.0/16


def _probe(ip, headers, cname=None, ptr=None):
    r = {"host": "h", "hostport": "h:443", "port": 443, "ips": [ip],
         "cname": cname or [], "ptr": ptr or [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers,
                          "set-cookie-list": []}}}
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    return r


def test_doc_ranges_are_not_global():
    # guards the premise of the file: the guard cannot fire on RFC-5737 IPs
    assert ipaddress.ip_address("203.0.113.5").is_global is False
    assert ipaddress.ip_address(NOT_A_CDN_IP).is_global is True


def test_spoofed_cloudflare_header_is_not_attributed():
    r = _probe(NOT_A_CDN_IP, {"server": "cloudflare"})
    att = r["attribution"]
    assert att["state"] == "UNKNOWN"
    assert att["vendor"] is None
    assert att["header_mismatch"] == "cloudflare"


def test_spoofed_fastly_header_is_not_attributed():
    # a bare Server header — a real Fastly edge would also send x-served-by
    r = _probe(NOT_A_CDN_IP, {"server": "fastly"})
    assert r["attribution"]["state"] == "UNKNOWN"
    assert r["attribution"]["header_mismatch"] == "fastly"


def test_real_cloudflare_in_range_still_attributed():
    r = _probe(CF_IP, {"server": "cloudflare", "cf-ray": "x"})
    assert r["attribution"]["state"] == "ATTRIBUTED"
    assert r["attribution"]["vendor"] == "cloudflare"
    assert "header_mismatch" not in r["attribution"]


def test_real_fastly_in_range_still_attributed():
    r = _probe(FASTLY_IP, {"server": "fastly", "x-served-by": "cache-abc"})
    assert r["attribution"]["state"] == "ATTRIBUTED"
    assert r["attribution"]["vendor"] == "fastly"


def test_hard_cname_evidence_overrides_the_guard():
    # a real Fastly edge can be outside the IP sample if DNS gave a CNAME;
    # the fastly.net CNAME is hard evidence, so the guard must NOT fire.
    r = _probe(NOT_A_CDN_IP, {"server": "fastly"}, cname=["x.fastly.net"])
    assert r["attribution"]["state"] == "ATTRIBUTED"
    assert r["attribution"]["vendor"] == "fastly"


def test_origin_exposure_is_not_treated_as_spoof():
    # CF header on an identified AWS origin is an origin EXPOSURE, not a spoof:
    # the attribution stays cloudflare so the exposure engine can flag the leak.
    r = _probe("13.197.169.144", {"server": "cloudflare"},
               ptr=["ec2-13-197-169-144.ap-south-1.compute.amazonaws.com"])
    assert r["attribution"]["state"] == "ATTRIBUTED"
    assert r["attribution"]["vendor"] == "cloudflare"
    assert "header_mismatch" not in r["attribution"]


def test_vendor_without_ranges_complete_keeps_header_attribution():
    # sucuri is header/cookie-identified and NOT ranges_complete; a header-only
    # match on a non-sucuri IP stays attributed (we can't prove it's wrong).
    r = _probe(NOT_A_CDN_IP, {"server": "nginx", "x-sucuri-id": "abc"})
    assert r["attribution"]["state"] == "ATTRIBUTED"
    assert r["attribution"]["vendor"] == "sucuri"


def test_private_only_ip_cannot_trigger_the_guard():
    r = _probe("10.0.0.5", {"server": "cloudflare"})
    # no globally-routable IP to judge against -> guard cannot fire
    assert r["attribution"].get("header_mismatch") is None


def test_ranges_complete_requires_nets():
    import pytest

    from w4f.signatures import SignatureError, _validate_vendor
    with pytest.raises(SignatureError):
        _validate_vendor({"name": "x", "ranges_complete": True,
                          "headers": {"server": "x"}})
    # a bool is required, too
    with pytest.raises(SignatureError):
        _validate_vendor({"name": "x", "ranges_complete": "yes",
                          "nets": ["1.2.3.0/24"]})


def test_report_surfaces_the_spoof_flag_and_note():
    from w4f import report
    r = _probe(NOT_A_CDN_IP, {"server": "cloudflare"})
    flags = [t for t, _ in report._flag_tokens(r)]
    assert "CDN-UNVERIFIED" in flags
    block = report.fmt_block(r)
    # the verbose block explains the mismatch and names the claimed vendor
    assert "no IP is in cloudflare's published ranges" in block
    # and it does NOT confidently name cloudflare as the edge
    assert "UNKNOWN" in block
    # the wording is factual, never an accusation (BYOIP/China are real edges)
    assert "cannot confirm" in block
    assert "spoof" not in block.lower()


def test_header_only_origin_does_not_suppress_the_guard():
    # A spoofer can set an origin-ish header (x-openresty) alongside the CDN
    # header. A header-only origin match explains nothing about the IP, so it
    # must NOT defer the guard — only HARD origin evidence (PTR/netblock/cname)
    # means a real origin exposure.
    r = _probe(NOT_A_CDN_IP, {"server": "cloudflare", "x-openresty": "1.21"})
    assert r["attribution"]["state"] == "UNKNOWN"
    assert r["attribution"]["header_mismatch"] == "cloudflare"


def test_cloudfront_range_mismatch():
    # CloudFront is ranges_complete (no customer BYOIP). A cloudfront header on
    # a non-CloudFront public IP cannot be confirmed; a real in-range edge is.
    CF_FRONT_IP = "13.32.0.5"   # inside CloudFront's 13.32.0.0/15
    spoof = _probe(NOT_A_CDN_IP, {"server": "cloudfront"})
    assert spoof["attribution"]["state"] == "UNKNOWN"
    assert spoof["attribution"]["header_mismatch"] == "aws-cloudfront"
    real = _probe(CF_FRONT_IP, {"server": "cloudfront", "x-amz-cf-id": "abc"})
    assert real["attribution"]["state"] == "ATTRIBUTED"
    assert real["attribution"]["vendor"] == "aws-cloudfront"


def test_cdn_unverified_surfaces_in_html_and_metrics():
    from w4f import report
    bad = _probe(NOT_A_CDN_IP, {"server": "cloudflare"})
    good = _probe(CF_IP, {"server": "cloudflare", "cf-ray": "x"})
    html = report.html_doc([bad, good])
    assert "Findings" in html and "CDN-UNVERIFIED" in html
    assert "cdn unverified" in html                   # summary card
    assert "cannot confirm cloudflare" in html        # finding detail
    m = report.metrics_doc([bad, good])
    assert "w4f_header_mismatch 1" in m                # one of the two
    # a clean host alone emits the gauge at 0 and no finding tag
    assert "w4f_header_mismatch 0" in report.metrics_doc([good])
    assert "CDN-UNVERIFIED" not in report._finding_tags(good)


def test_distinctive_operational_header_means_real_edge_byoip():
    # A real edge on an uncommon IP (Cloudflare BYOIP, e.g. Stack Overflow on
    # its own 198.252.x range) still answers with the vendor's operational
    # header (cf-ray). That is NOT a lazy spoof — stay attributed, never
    # CDN-UNVERIFIED. Empirical false positive found on a real sweep.
    r = _probe(NOT_A_CDN_IP, {"server": "cloudflare", "cf-ray": "abc123-SIN"})
    assert r["attribution"]["state"] == "ATTRIBUTED"
    assert r["attribution"]["vendor"] == "cloudflare"
    assert "header_mismatch" not in r["attribution"]


def test_fastly_served_byoip_range_stays_attributed():
    # Fastly serving GitHub Pages on GitHub's own 185.199.108.0/22 answers with
    # x-served-by (a distinctive Fastly header), not a bare Server. Stay
    # attributed. Empirical false positive found on a real sweep.
    r = _probe(NOT_A_CDN_IP, {"x-served-by": "cache-iad-kcgs7200139-IAD",
                              "x-cache": "HIT", "via": "1.1 varnish"})
    assert r["attribution"]["state"] == "ATTRIBUTED"
    assert r["attribution"]["vendor"] == "fastly"


def test_cdn_cookie_also_means_real_edge():
    # a real Cloudflare edge sets __cf_bm; a cookie match is not a bare-Server
    # lazy spoof, so stay attributed.
    bare = _probe(NOT_A_CDN_IP, {"server": "cloudflare"})
    assert bare["attribution"]["state"] == "UNKNOWN"   # bare -> still flagged
    r3 = {"host": "h", "hostport": "h:443", "port": 443, "ips": [NOT_A_CDN_IP],
          "cname": [], "ptr": [], "error": None,
          "tls": {"tls_version": "TLSv1.3", "mtls": False,
                  "http": {"status": "HTTP/1.1 200 OK",
                           "headers": {"server": "cloudflare"},
                           "set-cookie-list": ["__cf_bm=xyz; path=/"]}}}
    from w4f.scanner import fingerprint
    from w4f.attribution import attribute
    r3["verdict"] = fingerprint(r3)
    r3["attribution"] = attribute(r3)
    assert r3["attribution"]["state"] == "ATTRIBUTED"
    assert r3["attribution"]["vendor"] == "cloudflare"
