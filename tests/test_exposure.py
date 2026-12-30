"""Exposure analysis: calibrated edge-vs-origin classification. The point is
restraint — ORIGIN_EXPOSED fires only on specific evidence; everything weaker
is EDGE_UNVERIFIED, never a false accusation."""

import pytest

from w4f import exposure as EXP
from w4f.attribution import attribute
from w4f.scanner import fingerprint


def _host(headers=None, cookies=None, cname=None, ptr=None, ips=None, cert=None, error=None):
    r = {"host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
         "ips": ips if ips is not None else ["192.0.2.10"], "cname": cname or [],
         "ptr": ptr or [], "error": error,
         "tls": {"tls_version": "TLSv1.3", "mtls": False, "cert": cert or {}, "http": {
             "status": "HTTP/1.1 200 OK", "headers": headers or {}, "set-cookie-list": cookies or []}}}
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    return r


def _state(**kw):
    return EXP.assess(_host(**kw))["exposure"]


CF_IP = "104.16.0.10"       # inside cloudflare's published range
CF_HDRS = {"server": "cloudflare", "cf-ray": "abc"}
EC2_PTR = ["ec2-13-197-169-144.ap-northeast-1.compute.amazonaws.com"]


def test_protected_when_ip_in_edge_range():
    assert _state(headers=CF_HDRS, ips=[CF_IP]) == EXP.PROTECTED


def test_origin_exposed_header_only_edge_on_raw_origin():
    # cloudflare claimed by header only, IP is a bare EC2 origin -> bypassable
    assert _state(headers=CF_HDRS, ips=["13.197.169.144"], ptr=EC2_PTR) == EXP.ORIGIN_EXPOSED


def test_not_exposed_when_edge_rests_on_hard_evidence():
    # same origin PTR, but the edge is proven by a CNAME (hard) -> not accused
    r = _host(headers=CF_HDRS, cname=["x.cdn.cloudflare.net"], ips=["13.197.169.144"], ptr=EC2_PTR)
    assert EXP.assess(r)["exposure"] != EXP.ORIGIN_EXPOSED


def test_edge_unverified_when_vendor_has_no_ranges():
    # f5 has no published ranges, so membership can't be decided -> honest unknown
    assert _state(cookies=["TS0188ab2f=0102; path=/"], ips=["203.0.113.9"]) == EXP.EDGE_UNVERIFIED


def test_edge_unverified_not_exposed_without_origin_evidence():
    # header-only edge, IP outside range, but PTR is not a known origin -> UNVERIFIED, not exposed
    assert _state(headers=CF_HDRS, ips=["203.0.113.9"], ptr=["gateway.example.net"]) == EXP.EDGE_UNVERIFIED


def test_direct_when_no_edge_recognised():
    assert _state(headers={"server": "nginx"}, ips=["203.0.113.9"]) == EXP.DIRECT


def test_unknown_on_error_or_no_ip():
    assert _state(headers={}, ips=[], error="DNS did not resolve") == EXP.UNKNOWN


def test_sibling_names_from_cert_san_passively():
    r = _host(cert={"san": ["www.example.com", "api.example.com", "*.internal.example.com"]})
    assert EXP.sibling_names(r) == ["api.example.com", "internal.example.com"]


@pytest.mark.parametrize("ptr_suffix", ["your-server.de", "secureserver.net", "ovh.net"])
def test_known_hosting_ptrs_count_as_origin(ptr_suffix):
    assert _state(headers=CF_HDRS, ips=["203.0.113.9"],
                  ptr=[f"host.{ptr_suffix}"]) == EXP.ORIGIN_EXPOSED
