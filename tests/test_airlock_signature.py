"""Airlock Gateway (Ergon Informatik) WAF/reverse-proxy, identified passively by
its AL_ session/load-balancing cookies (it forwards the origin's Server header,
so like FortiWeb it is invisible in the Server string)."""

from w4f.scanner import fingerprint
from w4f.attribution import attribute, role_of


def _r(headers=None, cookies=None):
    return {"cname": [], "ips": [], "tls": {"http": {
        "headers": headers or {}, "set-cookie-list": cookies or []}}}


def _airlock(result):
    return next((m for m in fingerprint(result) if m["vendor"] == "airlock"), None)


def test_al_sess_variants_match_airlock():
    for ck in ("AL_SESS-S=abc", "AL_SESS_IXOP-S=def", "AL_SESS=ghi"):
        m = _airlock(_r(cookies=[ck]))
        assert m and role_of(m) == "edge", ck


def test_al_balance_matches_airlock():
    assert _airlock(_r(cookies=["AL_BALANCE-S=xyz"])) is not None


def test_al_lb_matches_airlock():
    # AL_LB is the newly-added, docs-unlisted corroborator — pin that it fires.
    assert _airlock(_r(cookies=["AL_LB-S=xyz"])) is not None


def test_airlock_waf_surfaces_above_apache_origin():
    # Airlock forwards the Apache Server header; the WAF edge must be primary,
    # Apache a layer — not "apache origin, no WAF".
    r = _r(headers={"server": "Apache"}, cookies=["AL_SESS-S=abc"])
    a = attribute(dict(r, verdict=fingerprint(r)))
    assert a["state"] == "ATTRIBUTED" and a["vendor"] == "airlock" and a["role"] == "edge"
    assert "apache" in [c["vendor"] for c in a.get("layers", [])]


def test_unrelated_al_cookies_do_not_match():
    # the rule is anchored to AL_SESS / AL_BALANCE, not a bare "AL_" or "AL":
    # an App Service ARRAffinity, an ALB cookie, and an unrelated AL_-prefixed
    # name must all miss.
    # the terminator ([-_=]) also rejects prefix-lookalikes with no boundary.
    for ck in ("ARRAffinity=q", "AWSALB=z", "AL_ENV_REMOTE_ADDR=1.2.3.4",
               "ALERT=1", "ALBUM=x", "al_lbaseline=1", "AL_SESSMENT=2",
               "AL_BALANCER_CUSTOM=3"):
        assert _airlock(_r(cookies=[ck])) is None, ck
