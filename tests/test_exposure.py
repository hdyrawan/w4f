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


# --- review regressions: calibration must not misfire -----------------------

def test_cross_host_grouping_never_merges_unrelated_orgs():
    # two unrelated orgs under gov.br must not be called INCONSISTENT
    a = _host(headers=CF_HDRS, ips=[CF_IP]); a["host"] = "www.ministry-a.gov.br"
    b = _host(headers={"server": "nginx"}, ips=["203.0.113.9"]); b["host"] = "portal.b.gov.br"
    EXP.annotate([a, b])
    assert not b["exposure"].get("inconsistent")
    assert EXP.registrable_domain("www.ministry-a.gov.br") != EXP.registrable_domain("portal.b.gov.br")


def test_cross_host_grouping_does_flag_true_siblings():
    a = _host(headers=CF_HDRS, ips=[CF_IP]); a["host"] = "www.bank.co.id"
    b = _host(headers={"server": "nginx"}, ips=["203.0.113.9"]); b["host"] = "vpn.bank.co.id"
    EXP.annotate([a, b])
    assert b["exposure"]["inconsistent"] and "www.bank.co.id" in b["exposure"]["protected_siblings"]


def test_ipv6_only_host_vs_ipv4_only_vendor_is_not_exposed():
    # vercel publishes only IPv4 ranges; an IPv6-only vercel host is undecidable,
    # never a false ORIGIN_EXPOSED even with an origin-looking PTR
    assert _state(headers={"server": "Vercel", "x-vercel-id": "a"},
                  ips=["2001:db8::1"], ptr=["host.your-server.de"]) == EXP.EDGE_UNVERIFIED


def test_origin_ptr_matches_suffix_not_substring():
    # "home.pl" must not match mid-hostname
    assert _state(headers=CF_HDRS, ips=["203.0.113.9"],
                  ptr=["x.myhome.plaza.com"]) == EXP.EDGE_UNVERIFIED
    assert _state(headers=CF_HDRS, ips=["203.0.113.9"],
                  ptr=["mail.home.pl"]) == EXP.ORIGIN_EXPOSED


def test_registry_and_multitenant_suffixes_are_never_siblings():
    # India's bank.in registry: each bank is a separate registrant
    a = _host(headers=CF_HDRS, ips=[CF_IP]); a["host"] = "bank-a.bank.in"
    b = _host(headers={"server": "nginx"}, ips=["203.0.113.9"]); b["host"] = "bank-b.bank.in"
    EXP.annotate([a, b])
    assert not b["exposure"].get("inconsistent")
    # multi-tenant hosting suffixes too
    for suffix in ("herokuapp.com", "s3.amazonaws.com", "netlify.app", "myshopify.com"):
        assert EXP.registrable_domain(f"x.{suffix}") != EXP.registrable_domain(f"y.{suffix}")


# --- passive origin discovery via certificate SANs --------------------------

def _cert_host(san, headers=None, ips=None, host="www.example.com"):
    r = _host(headers=headers or {"server": "cloudflare", "cf-ray": "a"},
              ips=ips or ["104.16.0.10"], cert={"san": san})
    r["host"] = host
    return r


def test_resolvable_siblings_filters_wildcards_and_other_domains():
    r = _cert_host(["www.example.com", "api.example.com", "*.example.com",
                    "mail.example.com", "unrelated.other.org", "bad host!"])
    sibs = EXP.resolvable_siblings(r)
    assert sibs == ["api.example.com", "mail.example.com"]   # sorted, own-domain, valid


def test_resolvable_siblings_caps_lookups():
    many = [f"h{i}.example.com" for i in range(50)]
    assert len(EXP.resolvable_siblings(_cert_host(many))) == EXP._MAX_SIBLING_LOOKUPS


@pytest.mark.parametrize("ips,ptrs,expected", [
    (["203.0.113.9"], ["host.your-server.de"], True),      # raw origin PTR, outside range
    (["104.16.0.10"], ["host.your-server.de"], False),     # inside a CDN range
    (["203.0.113.9"], ["gw.example.net"], False),          # outside range but not origin PTR
    (["2001:db8::1"], ["host.your-server.de"], True),      # a raw IPv6 origin is a real lead (origin PTR is the guard)
    ([], [], False),
])
def test_origin_candidate_gate(ips, ptrs, expected):
    got = EXP.origin_candidate("api.example.com", ips, ptrs)
    assert (got is not None) == expected
    if got:
        assert got["name"] == "api.example.com" and ips[0] in got["ips"]


def test_find_origin_candidates_dedupes_and_excludes_third_parties():
    # two hosts share a cert that lists one leaking sibling + one unrelated domain
    r1 = _cert_host(["www.example.com", "api.example.com", "unrelated.other.org"],
                    host="www.example.com")
    r2 = _cert_host(["shop.example.com", "api.example.com"], host="shop.example.com")
    for r in (r1, r2):
        r["verdict"] = fingerprint(r); r["attribution"] = attribute(r)
    results = [r1, r2]
    EXP.annotate(results)
    calls = []

    def resolve(name):
        calls.append(name)
        return {"api.example.com": {"ips": ["203.0.113.9"], "ptr": ["h.your-server.de"]}
                }.get(name, {"ips": ["198.51.100.7"], "ptr": ["x.example.net"]})

    EXP.find_origin_candidates(results, resolve)
    # api.example.com resolved exactly once (sweep dedupe), third-party never resolved
    assert calls.count("api.example.com") == 1
    assert "unrelated.other.org" not in calls
    # both hosts get the candidate; neither host's own state changes
    for r in results:
        assert [c["name"] for c in r["exposure"]["origin_candidates"]] == ["api.example.com"]
        assert r["exposure"]["exposure"] == EXP.PROTECTED


def test_find_origin_candidates_degrades_without_ptr():
    # no dnspython => resolver returns IPs but no PTR => no candidate, no crash
    r = _cert_host(["www.example.com", "api.example.com"])
    r["verdict"] = fingerprint(r); r["attribution"] = attribute(r)
    EXP.annotate([r])
    EXP.find_origin_candidates([r], lambda n: {"ips": ["203.0.113.9"], "ptr": []})
    assert not (r["exposure"].get("origin_candidates"))


def test_find_origin_candidates_resolver_errors_are_swallowed():
    r = _cert_host(["www.example.com", "api.example.com"])
    r["verdict"] = fingerprint(r); r["attribution"] = attribute(r)
    EXP.annotate([r])
    def boom(name): raise RuntimeError("dns down")
    EXP.find_origin_candidates([r], boom)   # must not raise
    assert not (r["exposure"].get("origin_candidates"))
