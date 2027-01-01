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
CF_LABEL = {"server": "cloudflare"}        # claimed, with no sign it handled the request
EC2_PTR = ["ec2-13-197-169-144.ap-northeast-1.compute.amazonaws.com"]


def test_protected_when_ip_in_edge_range():
    assert _state(headers=CF_HDRS, ips=[CF_IP]) == EXP.PROTECTED


def test_origin_exposed_header_only_edge_on_raw_origin():
    # cloudflare claimed by header only, IP is a bare EC2 origin -> bypassable
    assert _state(headers=CF_LABEL, ips=["13.197.169.144"], ptr=EC2_PTR) == EXP.ORIGIN_EXPOSED
    # with cloudflare's own request id the request went through it, so it was not bypassed
    assert _state(headers=CF_HDRS, ips=["13.197.169.144"], ptr=EC2_PTR) == EXP.EDGE_UNVERIFIED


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


def test_errored_host_with_ips_is_unknown_not_direct():
    # A host that RESOLVED but then errored (refused/timeout/TLS failure) must be
    # UNKNOWN, never DIRECT — it never answered, so "traffic reaches it directly"
    # would be a lie, and a transient timeout must not read as a protection change.
    out = EXP.assess(_host(headers={}, ips=["203.0.113.9"], error="Connection refused"))
    assert out["exposure"] == EXP.UNKNOWN
    assert "did not respond" in out["reason"]


def test_noncovering_cert_does_not_mask_origin_exposure():
    # A raw origin presenting a vendor cert that does NOT cover the host
    # (cert_mismatch) must not have that cert counted as HARD edge-proof that
    # suppresses ORIGIN_EXPOSED. A COVERING cert keeps its weight (BYOIP safe).
    cert = {"issuer_org": "Cloudflare, Inc.", "issuer": "Cloudflare Inc ECC CA-3",
            "san": ["unrelated.example"], "subject": "unrelated.example",
            "spki_sha256": "cd" * 32}
    ec2 = ["ec2-203-0-113-50.compute-1.amazonaws.com"]

    def mk(mismatch, ptr):
        # mirror probe_one: fingerprint() reads the top-level result['cert'] that
        # probe_one copies out of tls['cert'] (scanner.py), so set it here too.
        r = _host(ips=["203.0.113.50"], ptr=ptr, cert=cert)
        r["cert"] = cert
        r["verdict"] = fingerprint(r)
        r["attribution"] = attribute(r)
        if mismatch:
            r["cert_mismatch"] = {"host": r["host"]}
        return r

    # cloudflare attributed by a cert that does NOT cover the host, on a raw origin
    assert "cert" in (mk(True, ec2)["attribution"].get("basis") or [])
    out = EXP.assess(mk(True, ec2))
    assert out["exposure"] == EXP.ORIGIN_EXPOSED
    assert "does not cover this host" in out["reason"]
    # same cert WITHOUT a mismatch (it covers the host) keeps HARD weight — not exposed
    assert EXP.assess(mk(False, ec2))["exposure"] != EXP.ORIGIN_EXPOSED
    # a mismatch with NO origin evidence is not an accusation either
    assert EXP.assess(mk(True, []))["exposure"] != EXP.ORIGIN_EXPOSED


def test_ipv6_host_on_ipv4_only_vendor_reports_family_gap_not_absence():
    # An IPv6-only host attributed to a vendor that publishes only IPv4 ranges
    # must NOT be told the vendor "has no published ranges" (false — it has IPv4
    # ones, just not this family). The verdict stays EDGE_UNVERIFIED; only the
    # reason text must be accurate.
    from w4f.vendors import VENDORS, vendor_nets
    v4only = next((v for v, m in VENDORS.items()
                   if m.get("nets") and all(n.version == 4 for n in vendor_nets(v))), None)
    assert v4only, "expected at least one vendor publishing only IPv4 ranges"
    # helper distinguishes a family gap (IPv6 host) from genuine range absence
    assert EXP._range_family_gap({"ips": ["2001:db8::1"]}, v4only) == "IPv6"
    assert EXP._range_family_gap({"ips": ["203.0.113.9"]}, v4only) is None
    assert EXP._range_family_gap({"ips": ["203.0.113.9"]}, "this-vendor-has-no-ranges") is None
    # and the accurate text flows through assess() for a real IPv6-only host
    # behind akamai (which publishes IPv4-only ranges in the table)
    if all(n.version == 4 for n in vendor_nets("akamai")):
        r = {"host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
             "ips": ["2001:db8::1"], "cname": ["example.com.edgekey.net"], "ptr": [],
             "tls": {"tls_version": "TLSv1.3", "mtls": False, "cert": {},
                     "http": {"status": "HTTP/1.1 200 OK", "headers": {}, "set-cookie-list": []}}}
        r["verdict"] = fingerprint(r)
        r["attribution"] = attribute(r)
        assert r["attribution"].get("vendor") == "akamai"
        out = EXP.assess(r)
        assert out["exposure"] == EXP.EDGE_UNVERIFIED
        assert "no published ranges" not in out["reason"] and "IPv6" in out["reason"]


def test_errored_host_with_verify_block_page_stays_protected():
    # A silent WAF (AWS-WAF behind CloudFront) answers --verify with its block
    # page even if the passive GET also errored. The block demonstrably filtered
    # the probe, so the host is PROTECTED — a flaky GET must not erase that.
    r = _host(headers={}, ips=["203.0.113.9"], error="Connection reset")
    r["attribution"] = {"state": "ERROR", "vendor": None, "role": None, "basis": []}
    r["block"] = {"vendor": "aws-waf", "source": "verify", "interception": False}
    out = EXP.assess(r)
    assert out["exposure"] == EXP.PROTECTED
    assert out["edge"] == "aws-waf"
    assert "block-page (verify)" in out.get("confirmed_by", "")
    # an INTERCEPTION block (a box on our path, not the host's WAF) does NOT rescue it
    r["block"] = {"vendor": "fortinet", "source": "verify", "interception": True}
    assert EXP.assess(r)["exposure"] == EXP.UNKNOWN


def test_ambiguous_edge_reason_names_rivals_not_none():
    # AMBIGUOUS attribution leaves vendor=None; the reason must name the tied
    # candidates, never render "None has no published ranges".
    r = _host(headers={"server": "zzz"}, ips=["203.0.113.9"])
    r["attribution"] = {"state": "AMBIGUOUS", "vendor": None, "role": "edge",
                        "basis": [], "candidates": [{"vendor": "fastly"}, {"vendor": "akamai"}]}
    out = EXP.assess(r)
    assert out["exposure"] == EXP.EDGE_UNVERIFIED
    assert "None" not in out["reason"]
    assert "fastly" in out["reason"] and "akamai" in out["reason"]


def test_ambiguous_edge_with_block_page_is_protected():
    # A demonstrated (non-interception) block page resolves the ambiguity: the
    # vendor that served its OWN refusal page is the inline edge, so the host is
    # PROTECTED — same reconciliation the ERROR and UNKNOWN branches already do.
    # Regression: the AMBIGUOUS branch used to ignore block_vendor, so an identical
    # block page read PROTECTED under UNKNOWN but EDGE_UNVERIFIED under AMBIGUOUS.
    def _ambig(block):
        r = _host(headers={"server": "zzz"}, ips=["203.0.113.9"])
        r["attribution"] = {"state": "AMBIGUOUS", "vendor": None, "role": "edge",
                            "basis": [], "candidates": [{"vendor": "cloudflare"},
                                                        {"vendor": "aws-cloudfront"}]}
        if block:
            r["block"] = block
        return EXP.assess(r)

    out = _ambig({"vendor": "cloudflare", "source": "verify", "interception": False})
    assert out["exposure"] == EXP.PROTECTED
    assert out["edge"] == "cloudflare"
    # no block page -> still EDGE_UNVERIFIED (behaviour preserved)
    assert _ambig(None)["exposure"] == EXP.EDGE_UNVERIFIED
    # an interception page is NOT a block page: ambiguity stands
    assert _ambig({"vendor": "cloudflare", "source": "verify",
                   "interception": True})["exposure"] == EXP.EDGE_UNVERIFIED


def test_sibling_names_from_cert_san_passively():
    r = _host(cert={"san": ["www.example.com", "api.example.com", "*.internal.example.com"]})
    assert EXP.sibling_names(r) == ["api.example.com", "internal.example.com"]


@pytest.mark.parametrize("ptr_suffix", ["your-server.de", "secureserver.net", "ovh.net"])
def test_known_hosting_ptrs_count_as_origin(ptr_suffix):
    assert _state(headers=CF_LABEL, ips=["203.0.113.9"],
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
    a = _host(headers=CF_HDRS, ips=[CF_IP]); a["host"] = "www.example.co.id"
    b = _host(headers={"server": "nginx"}, ips=["203.0.113.9"]); b["host"] = "vpn.example.co.id"
    EXP.annotate([a, b])
    assert b["exposure"]["inconsistent"] and "www.example.co.id" in b["exposure"]["protected_siblings"]


def test_ip_literals_are_never_siblings():
    # 104.18.0.1 and 45.33.0.1 must NOT group just because both end ".0.1";
    # the two-label fallback would otherwise key both on "0.1" and let one mark
    # the other INCONSISTENT when scanning an IP list.
    assert EXP.registrable_domain("104.18.0.1") == "104.18.0.1"
    assert EXP.registrable_domain("45.33.0.1") == "45.33.0.1"
    assert EXP.registrable_domain("104.18.0.1") != EXP.registrable_domain("45.33.0.1")
    assert EXP.registrable_domain("2001:db8::1") == "2001:db8::1"
    a = _host(headers=CF_HDRS, ips=[CF_IP]); a["host"] = "104.18.0.1"
    b = _host(headers={"server": "nginx"}, ips=["45.33.0.1"]); b["host"] = "45.33.0.1"
    EXP.annotate([a, b])
    assert not b["exposure"].get("inconsistent")


def test_ipv6_only_host_vs_ipv4_only_vendor_is_not_exposed():
    # vercel publishes only IPv4 ranges; an IPv6-only vercel host is undecidable,
    # never a false ORIGIN_EXPOSED even with an origin-looking PTR
    assert _state(headers={"server": "Vercel", "x-vercel-id": "a"},
                  ips=["2001:db8::1"], ptr=["host.your-server.de"]) == EXP.EDGE_UNVERIFIED


def test_origin_ptr_matches_suffix_not_substring():
    # "home.pl" must not match mid-hostname
    assert _state(headers=CF_LABEL, ips=["203.0.113.9"],
                  ptr=["x.myhome.plaza.com"]) == EXP.EDGE_UNVERIFIED
    assert _state(headers=CF_LABEL, ips=["203.0.113.9"],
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


# --- block-page reconciliation (exposure <-> --verify/passive block) ---------
# A non-interception block page is the edge's OWN refusal page: decisive proof
# the edge is inline. assess() must reconcile it instead of contradicting it.

def _with_block(host: dict, vendor: str, source: str = "verify") -> dict:
    host["block"] = {"vendor": vendor, "source": source, "confidence": 95}
    return EXP.assess(host)


def test_silent_waf_block_page_is_protected_not_direct():
    # FortiWeb/AWS-WAF are passively silent -> UNKNOWN -> DIRECT; their --verify
    # block page proves the edge is inline.
    h = _host(headers={"server": "nginx"}, ips=["203.0.113.9"])
    assert EXP.assess(h)["exposure"] == EXP.DIRECT          # before
    out = _with_block(h, "fortiweb")
    assert out["exposure"] == EXP.PROTECTED
    assert out["edge"] == "fortiweb"
    assert out["confirmed_by"] == "block-page (verify)"


def test_same_vendor_block_confirms_unverified_edge():
    # a cookie-attributed vendor with no published ranges is EDGE_UNVERIFIED;
    # its own block page confirms it inline.
    h = _host(cookies=["TS0188ab2f=0102; path=/"], ips=["203.0.113.9"])
    assert EXP.assess(h)["exposure"] == EXP.EDGE_UNVERIFIED
    assert _with_block(h, "f5", source="passive")["exposure"] == EXP.PROTECTED


def test_sublabel_block_vendor_confirms_edge():
    # f5's block page reports vendor 'f5-asm' (a sublabel of the 'f5' edge).
    h = _host(cookies=["BIGipServer~p~vs=rd1o0; path=/"], ips=["203.0.113.9"])
    assert _with_block(h, "f5-asm")["exposure"] == EXP.PROTECTED


def test_own_block_page_prevents_false_origin_exposed():
    # header-only cloudflare on a raw EC2 origin would be ORIGIN_EXPOSED, but if
    # cloudflare's OWN block page came back the traffic passed THROUGH it.
    h = _host(headers=CF_LABEL, ips=["13.197.169.144"], ptr=EC2_PTR)
    assert EXP.assess(h)["exposure"] == EXP.ORIGIN_EXPOSED   # before
    assert _with_block(h, "cloudflare")["exposure"] == EXP.PROTECTED


def test_mismatched_vendor_block_does_not_mask_origin_exposed():
    # a DIFFERENT vendor's block page is a conflict, not confirmation: a real
    # ORIGIN_EXPOSED must survive it (never silently masked).
    h = _host(headers=CF_LABEL, ips=["13.197.169.144"], ptr=EC2_PTR)
    assert _with_block(h, "fortiweb")["exposure"] == EXP.ORIGIN_EXPOSED


def test_interception_block_never_confirms_edge():
    # an interception page is kept out of result['block'] by probe_one; even if
    # one leaked in, _block_confirms_edge must ignore it.
    h = _host(headers={"server": "nginx"}, ips=["203.0.113.9"])
    h["block"] = {"vendor": "fortinet", "interception": True, "source": "verify"}
    assert EXP.assess(h)["exposure"] == EXP.DIRECT


def test_product_of_block_confirms_edge():
    # aws-waf is product_of aws-cloudfront (the WAF IS cloudfront's enforcement
    # point) -> a cloudfront edge with an aws-waf block page is proven inline.
    h = _host(headers={"x-amz-cf-id": "abc", "server": "CloudFront"}, ips=["203.0.113.7"])
    assert h["attribution"]["vendor"] == "aws-cloudfront"
    out = _with_block(h, "aws-waf")
    assert out["exposure"] == EXP.PROTECTED
    assert "aws-waf" in out["reason"]          # the real block vendor is named, not hidden


def test_runs_on_network_block_does_not_confirm_platform_edge():
    # vercel runs_on cloudflare (shared infra), but a cloudflare block page must
    # NOT 'confirm' the vercel edge (parent/shared-infra overreach). A genuine
    # ORIGIN_EXPOSED on the platform edge survives it.
    from w4f.vendors import VENDORS
    assert "cloudflare" in VENDORS["vercel"]["runs_on"]
    h = _host(headers={"server": "Vercel"}, ptr=EC2_PTR, ips=["13.197.169.144"])
    assert h["attribution"]["vendor"] == "vercel"
    assert EXP.assess(h)["exposure"] == EXP.ORIGIN_EXPOSED
    assert _with_block(h, "cloudflare")["exposure"] == EXP.ORIGIN_EXPOSED


def test_host_resident_waf_reason_does_not_overclaim_edge():
    # a raw nginx origin running a host-resident WAF (wordfence) that answers
    # --verify is PROTECTED, but the reason must not claim a fronting edge.
    h = _host(headers={"server": "nginx"}, ips=["203.0.113.9"])
    out = _with_block(h, "wordfence")
    assert out["exposure"] == EXP.PROTECTED
    assert "filtering this host" in out["reason"]
    assert "inline" not in out["reason"]       # no network-edge over-claim


# --- mixed-A-record bypass (origin left in DNS next to the CDN) --------------

def test_mixed_rrset_surfaces_origin_alongside_edge():
    # a real cloudflare edge IP (in range) + a raw EC2 origin IP on the SAME
    # name: PROTECTED (the edge IS inline) but the origin is surfaced loudly.
    h = _host(headers=CF_HDRS, ips=[CF_IP, "13.197.169.144"], ptr=EC2_PTR)
    out = EXP.assess(h)
    assert out["exposure"] == EXP.PROTECTED              # edge genuinely inline
    cands = out.get("origin_candidates") or []
    assert len(cands) == 1 and cands[0]["via"] == "rrset"
    assert cands[0]["ips"] == ["13.197.169.144"]         # only the origin, not the CF IP
    assert CF_IP not in cands[0]["ips"]


def test_mixed_rrset_homogeneous_cdn_not_flagged():
    # two CF IPs, no origin PTR -> no bypass candidate (nothing to surface).
    h = _host(headers=CF_HDRS, ips=[CF_IP, "104.16.0.11"], ptr=["x.cloudflare.com"])
    assert not (EXP.assess(h).get("origin_candidates"))


def test_mixed_rrset_byoip_without_origin_ptr_not_accused():
    # an out-of-range IP alongside the CF IP but with NO raw-origin PTR could be
    # CF BYOIP (trap #10): the two-part standard means it is NOT accused.
    h = _host(headers=CF_HDRS, ips=[CF_IP, "203.0.113.50"], ptr=["edge.somecdn.example"])
    assert not (EXP.assess(h).get("origin_candidates"))


def test_mixed_rrset_requires_edge_in_record():
    # a plain raw origin (no edge IP in the A-record) is DIRECT/ORIGIN_EXPOSED,
    # not a bypass candidate -- it IS the origin, there is no edge to bypass.
    h = _host(headers=CF_HDRS, ips=["13.197.169.144"], ptr=EC2_PTR)
    assert not (EXP.assess(h).get("origin_candidates"))


def test_mixed_rrset_reports_all_out_of_range_ips_for_human():
    # multiple out-of-range IPs alongside the edge are all reported together
    # (flat name-level PTR) so the human disambiguates which is the origin.
    h = _host(headers=CF_HDRS, ips=[CF_IP, "13.197.169.144", "203.0.113.77"], ptr=EC2_PTR)
    out = EXP.assess(h)
    assert out["exposure"] == EXP.PROTECTED
    cands = out.get("origin_candidates") or []
    assert len(cands) == 1
    assert set(cands[0]["ips"]) == {"13.197.169.144", "203.0.113.77"}
    assert CF_IP not in cands[0]["ips"]


def test_rrset_and_san_candidates_coexist_without_collision():
    # a host with BOTH a mixed A-record (own origin IP) AND a leaking cert-SAN
    # sibling must surface both candidates: different names, no overwrite/merge.
    h = _cert_host(["www.example.com", "api.example.com"],
                   ips=[CF_IP, "13.197.169.144"], host="www.example.com")
    h["ptr"] = EC2_PTR
    h["verdict"] = fingerprint(h); h["attribution"] = attribute(h)
    EXP.annotate([h])                                    # assess() sets the rrset candidate
    assert any(c.get("via") == "rrset" for c in h["exposure"]["origin_candidates"])
    EXP.find_origin_candidates([h], lambda n: {"ips": ["203.0.113.9"],
                                               "ptr": ["host.your-server.de"]})
    cands = h["exposure"]["origin_candidates"]
    by_name = {c["name"]: c for c in cands}
    assert by_name["www.example.com"].get("via") == "rrset"   # own A-record origin
    assert by_name["api.example.com"].get("via") is None       # SAN sibling (no via)
    assert h["exposure"]["exposure"] == EXP.PROTECTED


def test_mixed_rrset_per_ip_ptr_excludes_byoip():
    # with per-IP PTR, a BYOIP address sharing the record (out of range but NOT a
    # hosting PTR) is excluded; only the address whose OWN PTR is an origin shows.
    h = _host(headers=CF_HDRS, ips=[CF_IP, "203.0.113.44", "13.197.169.144"], ptr=EC2_PTR)
    h["ptr_by_ip"] = {"13.197.169.144": EC2_PTR,
                      "203.0.113.44": ["cache.somecdn.example"],
                      CF_IP: ["x.cloudflare.com"]}
    cands = EXP.assess(h).get("origin_candidates") or []
    assert len(cands) == 1 and cands[0]["ips"] == ["13.197.169.144"]
    assert "203.0.113.44" not in cands[0]["ips"]


def test_mixed_rrset_name_level_fallback_without_per_ip_ptr():
    # no ptr_by_ip (degraded/no-dnspython or older result): fall back to the
    # name-level rule (every out-of-range IP) — unchanged conservative behaviour.
    h = _host(headers=CF_HDRS, ips=[CF_IP, "203.0.113.44", "13.197.169.144"], ptr=EC2_PTR)
    cands = EXP.assess(h).get("origin_candidates") or []
    assert len(cands) == 1
    assert set(cands[0]["ips"]) == {"203.0.113.44", "13.197.169.144"}


# --- cert_health: passive TLS-hygiene observation (v0.26.0) ------------------

def test_cert_health_boundaries():
    assert EXP.cert_health({"days_remaining": -1}) == "expired"
    assert EXP.cert_health({"days_remaining": 0}) == "expiring"
    assert EXP.cert_health({"days_remaining": EXP.CERT_SOON_DAYS}) == "expiring"
    assert EXP.cert_health({"days_remaining": EXP.CERT_SOON_DAYS + 1}) == "ok"
    assert EXP.cert_health({"days_remaining": 365}) == "ok"


def test_cert_health_none_without_expiry():
    # no cert parsed (DNS/TLS failure, degraded read) -> no finding, not "ok"
    assert EXP.cert_health({}) is None
    assert EXP.cert_health({"subject": "CN=x"}) is None


def test_cert_health_never_raises_on_non_numeric_days():
    # report.py recomputes cert_health from a reloaded/cross-version cert dict;
    # a non-numeric days_remaining must yield "unknown" (None), never raise at
    # render time -- the same contract cert_weak_crypto upholds for key_size.
    # A numeric STRING is still coerced ("45" -> 45.0 -> a real verdict).
    assert EXP.cert_health({"days_remaining": "45"}) == "ok"
    assert EXP.cert_health({"days_remaining": "-3"}) == "expired"
    for bad in ("abc", "", "45 days", [], {}, object()):
        assert EXP.cert_health({"days_remaining": bad}) is None
    # NaN / Inf are not a real remaining-lifetime -> unknown, not a false "ok"
    assert EXP.cert_health({"days_remaining": float("nan")}) is None
    assert EXP.cert_health({"days_remaining": float("inf")}) is None
    assert EXP.cert_health({"days_remaining": float("-inf")}) is None


def test_cert_health_orthogonal_to_attribution_and_exposure():
    # an expired cert must not change the edge verdict or the exposure state:
    # it is a hygiene observation, not an attribution or exposure signal.
    h = _host(headers=CF_HDRS, ips=[CF_IP])
    h["tls"]["cert"] = {"days_remaining": -500}
    h["verdict"] = fingerprint(h)
    att = attribute(h)
    assert att.get("vendor") == "cloudflare"
    assert EXP.assess(h)["exposure"] == EXP.PROTECTED
    assert EXP.cert_health(h["tls"]["cert"]) == "expired"


def _cert_span(total_days, remaining_days):
    import datetime as _dt
    na = _dt.datetime(2030, 1, 1, tzinfo=_dt.timezone.utc)
    nb = na - _dt.timedelta(days=total_days)
    return {"not_before": nb.isoformat(), "not_after": na.isoformat(),
            "days_remaining": remaining_days}


def test_cert_health_lifetime_ratio_spares_short_lived_certs():
    # a healthy short-lived cert is observed mid-life with few days left by
    # design; the lifetime-ratio gate must not flag it as a failing renewal.
    assert EXP.cert_health(_cert_span(6, 3)) == "ok"      # 0.2*6 = 1.2d window
    assert EXP.cert_health(_cert_span(47, 20)) == "ok"    # 0.2*47 = 9.4d window
    # ...but a short-lived cert genuinely near zero still flags
    assert EXP.cert_health(_cert_span(6, 1)) == "expiring"
    assert EXP.cert_health(_cert_span(47, 8)) == "expiring"


def test_cert_health_absolute_floor_rules_for_long_certs():
    # for normal/long certs the 14-day absolute floor rules (ratio*lifetime is
    # larger, so min() keeps 14d), and unknown-lifetime falls back to the floor.
    assert EXP.cert_health(_cert_span(90, 20)) == "ok"
    assert EXP.cert_health(_cert_span(90, 13)) == "expiring"
    assert EXP.cert_health(_cert_span(365, 10)) == "expiring"   # not flagged at 54d (ratio)
    assert EXP.cert_health(_cert_span(365, 30)) == "ok"
    assert EXP.cert_health({"days_remaining": 14}) == "expiring"  # no lifetime -> floor
    assert EXP.cert_health({"days_remaining": 15}) == "ok"


def test_cert_lifetime_days_handles_unparseable():
    assert EXP._cert_lifetime_days({}) is None
    assert EXP._cert_lifetime_days({"not_before": "garbage", "not_after": "x"}) is None


def test_cert_health_degenerate_dates_fall_back_to_floor():
    # a hostile endpoint controls its own cert's date fields: a reversed
    # (not_after < not_before) or zero-length (nb == na) span must not crash or
    # pass a negative/zero lifetime into the ratio gate — it falls back to the
    # 14-day absolute floor (life > 0 guard), and `expired` is still decided
    # first from days_remaining.
    rev = {"not_before": "2030-01-01T00:00:00+00:00",
           "not_after": "2029-01-01T00:00:00+00:00", "days_remaining": 5}
    assert EXP.cert_health(rev) == "expiring"      # floor (not ratio of a negative span)
    assert EXP._cert_lifetime_days(rev) < 0
    zero = {"not_before": "2030-01-01T00:00:00+00:00",
            "not_after": "2030-01-01T00:00:00+00:00", "days_remaining": 20}
    assert EXP._cert_lifetime_days(zero) == 0
    assert EXP.cert_health(zero) == "ok"           # 20d > 14d floor
    # expired is decided before the lifetime math even with degenerate dates
    assert EXP.cert_health({**rev, "days_remaining": -3}) == "expired"


# --- cert_weak_crypto: weak-crypto hygiene (v0.27.0) ------------------------

def test_cert_weak_crypto_flags_deprecated_sig_and_small_key():
    assert EXP.cert_weak_crypto(
        {"signature": "sha1WithRSAEncryption", "key_type": "RSA", "key_size": 1024}) == [
        "deprecated signature (SHA1)", "undersized RSA key (1024-bit)"]
    assert EXP.cert_weak_crypto(
        {"signature": "md5WithRSAEncryption", "key_type": "RSA", "key_size": 2048}) == [
        "deprecated signature (MD5)"]
    assert EXP.cert_weak_crypto(
        {"signature": "ecdsa-with-SHA256", "key_type": "EC", "key_size": 224}) == [
        "undersized EC key (224-bit)"]


def test_cert_weak_crypto_sound_certs_are_clean():
    # SHA-256/384 must never match the sha1 token; modern keys are sound.
    assert EXP.cert_weak_crypto(
        {"signature": "sha256WithRSAEncryption", "key_type": "RSA", "key_size": 2048}) == []
    assert EXP.cert_weak_crypto(
        {"signature": "ecdsa-with-SHA384", "key_type": "EC", "key_size": 256}) == []
    # Ed25519 reports key_size 0 but is strong — never flagged on size.
    assert EXP.cert_weak_crypto(
        {"signature": "ed25519", "key_type": "Ed25519", "key_size": 0}) == []


def test_cert_weak_crypto_conservative_on_unknowns():
    # unknown key type, an unnamed dotted-OID signature, and an empty cert must
    # never produce a false accusation.
    assert EXP.cert_weak_crypto(
        {"signature": "sha256WithRSAEncryption", "key_type": "GOST", "key_size": 512}) == []
    assert EXP.cert_weak_crypto(
        {"signature": "1.2.840.113549.1.1.5", "key_type": "RSA", "key_size": 2048}) == []
    assert EXP.cert_weak_crypto({}) == []


def test_cert_weak_crypto_orthogonal_to_verdict():
    h = _host(headers=CF_HDRS, ips=[CF_IP])
    h["tls"]["cert"] = {"signature": "sha1WithRSAEncryption", "key_type": "RSA", "key_size": 1024}
    h["verdict"] = fingerprint(h)
    assert attribute(h).get("vendor") == "cloudflare"
    assert EXP.assess(h)["exposure"] == EXP.PROTECTED
    assert EXP.cert_weak_crypto(h["tls"]["cert"])


# --- carrier-confirmed PROTECTED for platform-hosted sites (finding #1) --------
# A platform that carries a server: header (Netlify/Vercel/GitHub-Pages) stays the
# primary vendor; the real carrier edge it runs_on is demoted to attribution
# `related` with HARD netblock evidence. assess() must USE that evidence (PROTECTED)
# instead of reporting EDGE_UNVERIFIED, but only under a strict gate so it never
# manufactures a false PROTECTED.

def _carrier_host(headers, ips, cname=None, ptr=None):
    r = {"host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
         "ips": ips, "cname": cname or [], "ptr": ptr or [], "cert": {},
         "tls": {"tls_version": "TLSv1.3", "mtls": False, "cert": {},
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers,
                          "set-cookie-list": []}}}
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    return r


def test_protected_via_carrier_netlify_on_aws_ga():
    r = _carrier_host({"server": "Netlify", "x-nf-request-id": "1"}, ["75.2.60.5"])
    out = EXP.assess(r)
    assert out["exposure"] == EXP.PROTECTED
    assert "aws-global-accelerator" in out["reason"]
    assert out.get("confirmed_by") == "carrier netblock (aws-global-accelerator)"


def test_protected_via_carrier_vercel_on_aws_ga():
    r = _carrier_host({"server": "Vercel", "x-vercel-id": "a"}, ["75.2.60.5"])
    assert EXP.assess(r)["exposure"] == EXP.PROTECTED


def test_protected_via_carrier_github_pages_on_fastly():
    r = _carrier_host({"server": "GitHub.com", "x-github-request-id": "a"},
                      ["151.101.0.10"], cname=["app.github.io"])
    assert EXP.assess(r)["exposure"] == EXP.PROTECTED


def test_own_range_protected_not_shadowed_by_carrier():
    # github-pages on ITS OWN published range stays PROTECTED with the own-range
    # reason — the carrier branch must not shadow a plain own-range PROTECTED.
    r = _carrier_host({"server": "GitHub.com", "x-github-request-id": "a"},
                      ["185.199.108.153"], cname=["app.github.io"])
    out = EXP.assess(r)
    assert out["exposure"] == EXP.PROTECTED
    assert "carrier" not in out["reason"]


def test_carrier_not_fired_on_spoofed_platform_header_over_ec2():
    # Server: Netlify spoofed on a raw EC2 box — the carrier is not in range, so
    # `related` has no netblock carrier and the gate cannot invent PROTECTED.
    r = _carrier_host({"server": "Netlify", "x-nf-request-id": "1"},
                      ["13.197.169.144"],
                      ptr=["ec2-13-197-169-144.ap-northeast-1.compute.amazonaws.com"])
    assert EXP.assess(r)["exposure"] != EXP.PROTECTED


def test_carrier_not_fired_when_platform_ip_out_of_carrier_range():
    r = _carrier_host({"server": "Netlify", "x-nf-request-id": "1"}, ["203.0.113.9"])
    assert EXP.assess(r)["exposure"] != EXP.PROTECTED


# --- structural over-firing guards (crafted attribution) -----------------------
def _crafted(primary, related, ips):
    return {"host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
            "ips": ips, "cname": [], "ptr": [], "cert": {},
            "tls": {"tls_version": "TLSv1.3", "mtls": False, "cert": {},
                    "http": {"status": "HTTP/1.1 200 OK", "headers": {}, "set-cookie-list": []}},
            "verdict": [], "attribution": {"vendor": primary, "state": "ATTRIBUTED",
                                           "basis": ["header"], "related": related}}


def test_carrier_role_origin_is_blocked():
    # a carrier recorded with role=origin (an origin cloud, not an edge) must not
    # confer PROTECTED even if netblock-confirmed.
    r = _crafted("netlify", [{"vendor": "aws-global-accelerator", "role": "origin",
                              "basis": ["netblock"]}], ["75.2.60.5"])
    assert EXP.assess(r)["exposure"] != EXP.PROTECTED


def test_carrier_addon_is_blocked():
    r = _crafted("netlify", [{"vendor": "aws-global-accelerator", "role": "edge",
                              "basis": ["netblock"], "addon": True}], ["75.2.60.5"])
    assert EXP.assess(r)["exposure"] != EXP.PROTECTED


def test_carrier_header_only_basis_is_blocked():
    # carrier named only by a spoofable header (no netblock in basis) — blocked.
    r = _crafted("netlify", [{"vendor": "aws-global-accelerator", "role": "edge",
                              "basis": ["headers"]}], ["75.2.60.5"])
    assert EXP.assess(r)["exposure"] != EXP.PROTECTED


def test_carrier_primary_does_not_run_on_it():
    # primary (imperva) does not runs_on the carrier — an unrelated edge in
    # `related` must not confer PROTECTED on it.
    r = _crafted("imperva", [{"vendor": "aws-global-accelerator", "role": "edge",
                              "basis": ["netblock"]}], ["75.2.60.5"])
    out = EXP.assess(r)
    assert out.get("confirmed_by") != "carrier netblock (aws-global-accelerator)"


def test_carrier_basis_claims_netblock_but_ip_out_of_range():
    # the authoritative membership test (_ip_in_edge_range), not the basis label,
    # decides: a lying basis=['netblock'] with an out-of-range IP is blocked.
    r = _crafted("netlify", [{"vendor": "aws-global-accelerator", "role": "edge",
                              "basis": ["netblock"]}], ["203.0.113.9"])
    assert EXP.assess(r)["exposure"] != EXP.PROTECTED
