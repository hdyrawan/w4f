"""A redirect to another host: its headers and block page say nothing about the
address of the host that was scanned."""

import json

import pytest

from w4f import origincheck, report, scanner
from w4f.attribution import attribute
from w4f.exposure import assess
from w4f.scanner import fingerprint

RAW = "203.0.113.50"
PTR = "ec2-203-0-113-50.compute-1.amazonaws.com"
SPLIT = {"dns_tls_host": "example.com", "http_host": "www.example.com"}


def host(split=None, status="HTTP/1.1 200 OK", ips=(RAW,), ptr=(PTR,), **extra):
    r = {"host": "example.com", "port": 443, "ips": list(ips), "ptr": list(ptr),
         "ptr_by_ip": {ip: list(ptr) for ip in ips}, "cname": [], "error": None,
         "tls": {"http": {"status": status, "set-cookie-list": [],
                          "headers": {"server": "cloudflare", "cf-ray": "abc-FRA"}}}, **extra}
    if split:
        r["evidence_split"] = split
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    return r


def test_same_host_header_on_a_raw_origin_is_still_exposed():
    assert assess(host())["exposure"] == "ORIGIN_EXPOSED"


def test_header_from_the_redirect_target_is_not_an_exposed_origin():
    e = assess(host(SPLIT))
    assert e["exposure"] == "EDGE_UNVERIFIED"
    assert "www.example.com" in e["reason"]


def test_generic_server_header_from_the_redirect_target_is_not_an_exposed_origin():
    def generic(split):
        r = host(split)
        r["tls"]["http"]["headers"] = {"server": "cloudflare"}
        r["verdict"] = fingerprint(r)
        r["attribution"] = attribute(r)
        return assess(r)["exposure"]
    assert generic(None) == "ORIGIN_EXPOSED"
    assert generic(SPLIT) == "EDGE_UNVERIFIED"


@pytest.mark.parametrize("vendor", ["cloudflare", "fortiweb"])
def test_passive_block_page_from_the_redirect_target_protects_nothing(vendor):
    block = {"vendor": vendor, "source": "passive"}
    assert assess(host(block=block, status="HTTP/1.1 403 Forbidden"))["exposure"] in (
        "PROTECTED", "ORIGIN_EXPOSED")
    e = assess(host(SPLIT, block=block, status="HTTP/1.1 403 Forbidden"))
    assert e["exposure"] == "EDGE_UNVERIFIED" and "confirmed_by" not in e


def test_block_page_provoked_on_the_scanned_host_still_counts():
    e = assess(host(SPLIT, block={"vendor": "cloudflare", "source": "verify"}))
    assert e["exposure"] == "PROTECTED"


def test_an_address_inside_the_edge_is_protected_whatever_the_redirect():
    assert assess(host(SPLIT, ips=("104.16.0.10",), ptr=()))["exposure"] == "PROTECTED"


def test_a_platform_seen_only_after_a_redirect_does_not_name_this_hosts_edge():
    def named(split):
        r = host(split, ips=("104.16.0.10",), ptr=())
        r["tls"]["http"]["headers"] = {"server": "Vercel", "x-vercel-id": "fra1::abc"}
        r["verdict"] = fingerprint(r)
        return attribute(r)["vendor"]
    assert named(None) == "vercel"            # it answered from this very address
    assert named(SPLIT) == "cloudflare"       # it answered somewhere else


def test_cookies_from_the_redirect_target_do_not_count_either():
    r = host(SPLIT)
    r["tls"]["http"].update(headers={"server": "cloudflare"}, **{"set-cookie-list": ["__cf_bm=x"]})
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    assert "cookies" in r["attribution"]["basis"]
    assert assess(r)["exposure"] == "EDGE_UNVERIFIED"


def test_this_hosts_own_certificate_still_exposes_it():
    att = {"state": "ATTRIBUTED", "vendor": "cloudflare", "role": "edge",
           "basis": ["cert", "headers"], "candidates": []}
    r = {**host(SPLIT), "attribution": att, "cert_mismatch": {"host": "example.com"}}
    assert assess(r)["exposure"] == "ORIGIN_EXPOSED"


def test_waf_proven_here_beats_an_edge_seen_over_there():
    e = assess(host(SPLIT, block={"vendor": "fortiweb", "source": "verify"}))
    assert (e["exposure"], e["edge"]) == ("PROTECTED", "fortiweb")


def test_platform_keeps_its_name_when_the_carrier_is_foreign_too():
    def named(split):
        r = host(split)
        r["tls"]["http"]["headers"] = {"server": "Vercel", "x-vercel-id": "a::b", "cf-ray": "a-FRA"}
        r["verdict"] = fingerprint(r)
        return attribute(r)["vendor"]
    assert named(SPLIT) == named(None) == "vercel"


@pytest.mark.parametrize("a, b, same", [
    ("bücher.example", "xn--bcher-kva.example", True), ("Example.com.", "example.com", True),
    ("2001:db8:0::1", "2001:db8::1", True), ("[2001:db8::1]", "2001:db8::1", True),
    ("example.com", "www.example.com", False), ("203.0.113.1", "203.0.113.2", False)])
def test_same_host(a, b, same):
    assert scanner._same_host(a, b) is same


def probe(monkeypatch, target, final, status="HTTP/1.1 200 OK", title=""):
    monkeypatch.setattr(scanner, "resolve", lambda h, **k: {
        "ips": [RAW], "ptr": [PTR], "ptr_by_ip": {RAW: [PTR]}, "cname": []})
    monkeypatch.setattr(scanner, "tls_probe", lambda *a, **k: {
        "tls_version": "TLSv1.3", "cert": None, "mtls": False, "http": {
            "status": status, "headers": {"server": "cloudflare", "cf-ray": "a-FRA"},
            "set-cookie-list": [], "redirects": [f"https://{final}/"], "final_host": final,
            "title": title, "head_text": title, "body_text": "served by cloudflare"}})
    return scanner.probe_one(target, "/", 1.0, True)


def test_another_spelling_of_the_same_name_hides_nothing(monkeypatch):
    r = probe(monkeypatch, "bücher.example", "xn--bcher-kva.example")
    assert "evidence_split" not in r and r["exposure"]["exposure"] == "ORIGIN_EXPOSED"


def test_reports_say_who_sent_the_block_page(monkeypatch):
    r = probe(monkeypatch, "example.com", "www.example.com", "HTTP/1.1 403 Forbidden",
              "Attention Required! | Cloudflare")
    assert r["block"]["host"] == "www.example.com" and r["exposure"]["exposure"] == "EDGE_UNVERIFIED"
    assert "by www.example.com" in report.fmt_block(r)
    md = report.md_doc([r])
    assert "normal request, from" in md and "--verify" not in md
    sarif = json.loads(report.sarif_doc([r]))
    assert any("redirected to www.example.com" in x["message"]["text"]
               for x in sarif["runs"][0]["results"])
    own = probe(monkeypatch, "example.com", "example.com", "HTTP/1.1 403 Forbidden",
                "Attention Required! | Cloudflare")
    assert "host" not in own["block"] and own["exposure"]["exposure"] == "PROTECTED"


ORIGIN = "203.0.113.60"
MOVED = {"location": "https://www.example.com/"}
CF = {"server": "cloudflare", "cf-ray": "a-FRA"}


def checked(split, here, there, www=None, **extra):
    """Run the real origin check. ``here`` and ``there`` are the headers that the
    scanned host's address and the candidate origin answer with, unredirected;
    ``www`` are the redirect target's."""
    def fetch(h, port, addr, addr_port, path, timeout, allow_internal):
        return {"address": addr, "port": addr_port, "phase": "done", "error_kind": None,
                "status": "HTTP/1.1 301 Moved", "status_code": 301, "error": "",
                "headers": {**MOVED, **(here if addr == RAW else there)}, "set-cookie-list": [],
                "title": "", "head_text": "", "body": b"", "body_complete": True,
                "body_capped": False, "body_error": None, "leaf_sha256": "aa", "cert": None,
                "chain_verified": True, "tls_version": "TLSv1.3", "bytes_received": 90}
    r = host(split, ptr=("gw.example.net",), **extra)
    if www:
        r["tls"]["http"]["headers"] = www
        r["verdict"] = fingerprint(r)
        r["attribution"] = attribute(r)
    r["exposure"] = assess(r)
    known = [origincheck.parse_known_origin(f"example.com={ORIGIN}")]
    origincheck.run([r], known, fetch=fetch, resolve=lambda *a, **k: {},
                    egress_control=lambda *a, **k: False)
    return r["exposure"]["exposure"], r["exposure"]["origin_checks"][0]


@pytest.fixture
def documentation_addresses_are_public(monkeypatch):
    monkeypatch.setattr(origincheck, "_is_internal_literal", lambda a: False)


@pytest.mark.usefixtures("documentation_addresses_are_public")
@pytest.mark.parametrize("here, there, state, exposure", [
    # the host has no edge: nothing is bypassed, so the headline stays
    ({}, {}, "serves-site", "EDGE_UNVERIFIED"),
    # the host itself answers through the edge, so this is a bypass
    (CF, {}, "serves-site", "ORIGIN_EXPOSED"),
    # the "origin" is the edge, whether or not the host shows that edge too
    (CF, CF, "edge", "EDGE_UNVERIFIED"),
    ({}, CF, "edge", "EDGE_UNVERIFIED")])
def test_origin_check_after_a_redirect(here, there, state, exposure):
    got, check = checked(SPLIT, here, there)
    assert (check["state"], got) == (state, exposure)
    assert ("bypassing cloudflare" in check["reason"]) is (exposure == "ORIGIN_EXPOSED")


@pytest.mark.usefixtures("documentation_addresses_are_public")
def test_origin_check_without_a_redirect_is_unchanged():
    assert checked(None, CF, {})[0] == "ORIGIN_EXPOSED"


SUCURI = {"server": "Sucuri/Cloudproxy", "x-sucuri-id": "15001"}
CLOUDFRONT = {"x-amz-cf-id": "abc", "x-amz-cf-pop": "FRA2-C1"}
VERCEL = {"server": "Vercel", "x-vercel-id": "fra1::abc"}
PROVOKED = {"block": {"vendor": "cloudflare", "source": "verify"}}


@pytest.mark.usefixtures("documentation_addresses_are_public")
@pytest.mark.parametrize("here, there, www, extra, state, exposure, edge", [
    (SUCURI, {}, CLOUDFRONT, {}, "serves-site", "ORIGIN_EXPOSED", "sucuri"),
    (CF, {}, VERCEL, {}, "serves-site", "ORIGIN_EXPOSED", "cloudflare"),
    ({}, {}, CF, PROVOKED, "serves-site", "ORIGIN_EXPOSED", "cloudflare"),
    (SUCURI, SUCURI, CLOUDFRONT, {}, "edge", "EDGE_UNVERIFIED", None)])
def test_an_edge_only_the_host_itself_shows_is_still_its_edge(
        here, there, www, extra, state, exposure, edge):
    got, check = checked(SPLIT, here, there, www, **extra)
    assert (check["state"], got) == (state, exposure)
    assert edge is None or f"bypassing {edge}" in check["reason"]
