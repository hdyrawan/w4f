"""HTTPS-RR evidence feeding attribution (v0.17.0): the ECH public_name as a
cname-class signal, and ipv4hint/ipv6hint as a netblock fallback. Offline."""

from w4f.scanner import fingerprint


def _r(ips=None, https=None, cname=None, headers=None):
    return {"cname": cname or [], "ips": ips or [], "https": https or {},
            "tls": {"http": {"headers": headers or {}, "set-cookie-list": []}}}


def test_ech_public_name_matches_cloudflare_as_cname():
    v = [m for m in fingerprint(_r(https={"ech_public_name": "cloudflare-ech.com"}))
         if m["vendor"] == "cloudflare"]
    assert v and "cname" in v[0]["categories"]


def test_ech_public_name_lookalike_rejected():
    # a trailing-labelled lookalike must NOT be attributed to cloudflare
    for pn in ("cloudflare-ech.com.evil.com", "notcloudflare-ech.com", "cloudflare-ech.org"):
        v = [m for m in fingerprint(_r(https={"ech_public_name": pn}))
             if m["vendor"] == "cloudflare"]
        assert not v, pn


def test_hint_netblock_fallback_when_a_record_elsewhere():
    # A record is not cloudflare, but the published ipv4hint is -> netblock via hint
    v = [m for m in fingerprint(_r(ips=["203.0.113.5"],
                                   https={"ipv4hint": ["104.16.1.1"]}))
         if m["vendor"] == "cloudflare"]
    assert v and "netblock" in v[0]["categories"]
    assert any("https-hint" in e for e in v[0]["evidence"])


def test_real_netblock_preferred_no_hint_noise():
    # when the real A record already matches, the hint adds no extra line
    v = [m for m in fingerprint(_r(ips=["104.16.1.1"],
                                   https={"ipv4hint": ["104.16.2.2"]}))
         if m["vendor"] == "cloudflare"]
    assert v and not any("https-hint" in e for e in v[0]["evidence"])


def test_non_vendor_hint_no_spurious_match():
    assert fingerprint(_r(ips=["203.0.113.5"],
                          https={"ipv4hint": ["198.51.100.9"]})) == []


def test_no_https_key_unchanged():
    # the common case (no HTTPS RR) must behave exactly as before
    assert fingerprint(_r(ips=["203.0.113.5"])) == []


def test_ech_public_name_confined_to_vetted_providers():
    # an ECH public_name is set unilaterally by the host; it must NOT be matched
    # against arbitrary vendors' cname rules (only a dedicated `ech` rule).
    for pn in ("x.fastly.net", "e123.akamaiedge.net", "x.edgekey.net",
               "something.azureedge.net"):
        assert fingerprint(_r(https={"ech_public_name": pn})) == [], pn
    # the one vetted identity still attributes cloudflare, with honest evidence
    m = [x for x in fingerprint(_r(https={"ech_public_name": "cloudflare-ech.com"}))
         if x["vendor"] == "cloudflare"][0]
    assert any("ech-public-name: cloudflare-ech.com" in e for e in m["evidence"])
