"""False alarms found by scanning ordinary popular sites twice."""

import pytest

from w4f import diff, exposure
from w4f.attribution import attribute
from w4f.scanner import fingerprint

RAW, PTR = "203.0.113.50", "50.113.0.203.bc.googleusercontent.com"
OTHER = "203.0.113.77"


def host(headers, cookies=(), ips=(RAW,), ptr=(PTR,), **extra):
    r = {"host": "www.example.com", "hostport": "www.example.com:443", "port": 443,
         "ips": list(ips), "ptr": list(ptr), "ptr_by_ip": {ip: list(ptr) for ip in ips},
         "cname": [], "error": None, "tls": {"http": {
             "status": "HTTP/1.1 200 OK", "headers": headers, "set-cookie-list": list(cookies)}},
         **extra}
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    r["exposure"] = exposure.assess(r)
    return r


# --- a CDN behind the address is not a CDN that was bypassed -------------------

@pytest.mark.parametrize("headers, cookies", [
    ({"server": "cloudflare", "cf-ray": "a-ORD", "via": "1.1 google"}, ()),
    ({"server": "nginx", "x-vercel-id": "cle1::a", "via": "1.1 google"}, ()),
    ({"server": "cloudflare"}, ["__cf_bm=x; path=/"])])
def test_a_request_the_cdn_handled_did_not_go_around_it(headers, cookies):
    e = host(headers, cookies)["exposure"]
    assert e["exposure"] == "EDGE_UNVERIFIED"
    assert "handled this request" in e["reason"]


def test_a_bare_server_label_on_a_raw_origin_is_still_exposed():
    assert host({"server": "cloudflare"})["exposure"]["exposure"] == "ORIGIN_EXPOSED"


# --- --baseline ----------------------------------------------------------------

def scanned(state, error=None):
    return {"host": "a", "hostport": "a:443", "error": error, "exposure": {"exposure": state},
            "attribution": {"state": "ERROR" if error else "UNKNOWN"}}


def regressions(old, new):
    return diff.diff_results([old], [new])["regressions"]


def test_a_host_that_answers_again_is_not_a_regression():
    assert regressions(scanned("UNKNOWN", "timed out"), scanned("DIRECT")) == 0


def test_real_regressions_still_count():
    assert regressions(scanned("PROTECTED"), scanned("DIRECT")) == 1
    assert regressions(scanned("UNKNOWN", "timed out"), scanned("ORIGIN_EXPOSED")) == 1


# --- --origins -----------------------------------------------------------------

def leads(r, sibling_ips):
    asked = []
    r["san"] = ["www.example.com", "origin.example.com"]
    r["cert"] = {"san": r["san"]}

    def resolve(name):
        asked.append(name)
        return {"ips": sibling_ips, "ptr": [PTR], "ptr_by_ip": {ip: [PTR] for ip in sibling_ips}}
    exposure.find_origin_candidates([r], resolve)
    return asked, [c["ips"] for c in r["exposure"].get("origin_candidates") or []]


CDN = {"headers": {"server": "cloudflare", "cf-ray": "a-FRA"}, "ips": ("104.16.0.10",), "ptr": ()}


def test_a_host_without_an_edge_has_nothing_to_bypass():
    r = host({"server": "nginx"}, ptr=())
    assert r["exposure"]["exposure"] == "DIRECT"
    assert leads(r, [OTHER]) == ([], [])


def test_the_hosts_own_address_is_not_a_hidden_origin():
    r = host({"server": "cloudflare", "cf-ray": "a-FRA"})
    assert leads(r, [RAW])[1] == []


def test_a_sibling_elsewhere_is_still_a_lead():
    assert leads(host(**CDN), [OTHER])[1] == [[OTHER]]


# --- what those fixes must not hide --------------------------------------------

def record(state, error=None, **att):
    return {"host": "a", "hostport": "a:443", "error": error, "exposure": {"exposure": state},
            "attribution": {"state": "ERROR" if error else "ATTRIBUTED", **att}}


@pytest.mark.parametrize("old", [
    record("PROTECTED", "timed out"),                                # --verify proved a WAF
    record("UNKNOWN", "timed out", vendor="cloudflare", role="edge")])   # its CNAME did
def test_losing_an_edge_seen_on_an_errored_host_is_a_regression(old):
    assert regressions(old, scanned("DIRECT")) == 1


def test_an_errored_origin_that_answers_again_is_not_a_regression():
    old = record("UNKNOWN", "timed out", vendor="aws-ec2", role="origin")
    assert regressions(old, scanned("DIRECT")) == 0


@pytest.mark.parametrize("headers", [
    {"x-powered-by": "WP Engine"}, {"x-cdn": "Imperva"}, {"powered-by": "Shopify"}])
def test_a_static_label_is_not_a_sign_of_passage(headers):
    r = host(headers)
    assert not exposure._handled_by(r, r["attribution"]["vendor"])


def test_the_cdns_own_waf_header_counts_and_another_vendors_does_not():
    r = host({"server": "cloudflare", "cf-waf-rule-id": "1"})
    assert r["exposure"]["exposure"] == "EDGE_UNVERIFIED"
    assert not exposure._handled_by(host({"server": "cloudflare", "x-amz-cf-id": "a"}), "cloudflare")


@pytest.mark.parametrize("kw", [
    {"headers": {"server": "Netlify", "x-nf-request-id": "1"}, "ptr": ()},
    {"headers": {"server": "Vercel", "x-vercel-id": "a::b"}, "ips": ("2001:db8::1",), "ptr": ()},
    {"headers": {"server": "cloudflare", "cf-ray": "a"}, "ptr": ("gw.example.net",)}])
def test_other_reasons_are_kept(kw):
    e = host(**kw)["exposure"]
    assert e["exposure"] == "EDGE_UNVERIFIED" and "handled this request" not in e["reason"]


def test_an_own_raw_address_next_to_the_edge_stays_a_lead():
    r = host(CDN["headers"], ips=("104.16.0.10", RAW), ptr=())
    assert r["exposure"]["exposure"] == "PROTECTED"
    assert leads(r, [RAW])[1] == [[RAW]]


def test_leads_are_kept_for_an_unconfirmed_edge_and_partly_shared_addresses():
    r = host({"server": "cloudflare", "cf-ray": "a-FRA"})
    assert r["exposure"]["exposure"] == "EDGE_UNVERIFIED"
    assert leads(r, [RAW, OTHER])[1] == [[RAW, OTHER]]


def test_an_only_address_behind_its_own_block_page_is_no_lead():
    r = host({"server": "cloudflare", "cf-ray": "a"}, block={"vendor": "cloudflare", "source": "passive"})
    assert r["exposure"]["exposure"] == "PROTECTED"
    assert leads(r, [RAW])[1] == []


def test_two_possible_edges_on_an_errored_host_are_not_none():
    old = record("UNKNOWN", "timed out", candidates=[{"vendor": "cloudflare"}, {"vendor": "akamai"}])
    assert regressions(old, scanned("DIRECT")) == 1


def test_another_hosts_certificate_does_not_outweigh_signs_of_passage():
    r = host({"server": "cloudflare", "cf-ray": "a"}, cert_mismatch={"host": "www.example.com"},
             issuer_org="Cloudflare, Inc.", cert={"issuer_org": "Cloudflare, Inc.", "san": ["a.test"]})
    assert "cert" in r["attribution"]["basis"] and r["exposure"]["exposure"] == "EDGE_UNVERIFIED"
