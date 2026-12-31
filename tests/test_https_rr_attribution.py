"""HTTPS-RR evidence feeding attribution (v0.17.0): the vetted ECH public_name
as a cname-class signal. ipv4hint/ipv6hint stay a pure observation and feed NO
attribution — tests here also lock that a stray hint can neither disarm the
ranges_contradict calibration nor manufacture a cross-vendor candidate. Offline."""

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


def test_hints_do_not_feed_netblock_attribution():
    # A published hint is NOT the connection path and is as spoofable as a
    # header: it must never carry netblock weight. A host whose A record is in
    # no vendor range, with a stray CF ipv4hint, stays unattributed.
    assert fingerprint(_r(ips=["203.0.113.5"],
                          https={"ipv4hint": ["104.16.1.1"]})) == []


def test_stray_hint_does_not_disarm_ranges_contradict():
    # server: cloudflare on a non-CF global IP must stay UNVERIFIED even with a
    # CF ipv4hint — the hint cannot silence the trap-#10 calibration.
    v = [m for m in fingerprint(_r(ips=["93.184.216.34"],
                                   https={"ipv4hint": ["104.16.1.1"]},
                                   headers={"server": "cloudflare"}))
         if m["vendor"] == "cloudflare"]
    assert v and v[0].get("ranges_contradict") is True
    assert "netblock" not in v[0]["categories"]


def test_stray_cross_vendor_hint_does_not_manufacture_candidate():
    # a real Fastly host (A in Fastly's range) + a stray CF hint stays Fastly
    # only — the hint must not manufacture a tying cloudflare edge candidate.
    vendors = {m["vendor"] for m in fingerprint(
        _r(ips=["151.101.1.1"], https={"ipv4hint": ["104.16.1.1"]}))}
    assert "cloudflare" not in vendors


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
