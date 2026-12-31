"""Bot-management add-on role (v0.15.0): a bot-manager rides alongside the edge,
never tie-blocking it. With a real edge it is an add-on (related); with no edge
it is itself the recognised defence (primary); it outranks a bare origin."""

from w4f.attribution import attribute
from w4f.scanner import fingerprint


def _att(headers=None, cname=(), ips=("203.0.113.9",)):
    r = {"host": "h", "hostport": "h:443", "port": 443, "ips": list(ips),
         "cname": list(cname), "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers or {},
                          "set-cookie-list": []}}}
    r["verdict"] = fingerprint(r)
    return attribute(r)


def _vendors(cands):
    return [c["vendor"] for c in cands]


def test_header_only_cdn_plus_bot_no_longer_unknown():
    # the azion/datadome class: a header-only CDN tied with a bot-manager header
    # used to fall to the weak-close-call UNKNOWN; now the CDN is the edge and
    # the bot is an add-on.
    a = _att({"x-azion-request-id": "x", "x-datadome": "protected"})
    assert a["state"] == "ATTRIBUTED"
    assert a["vendor"] == "azion"
    assert "datadome" in _vendors(a.get("related") or [])
    assert "datadome" not in _vendors(a.get("alternatives") or [])


def test_bot_only_host_still_attributes_to_the_bot():
    a = _att({"x-datadome": "protected"})
    assert a["state"] == "ATTRIBUTED"
    assert a["vendor"] == "datadome"


def test_major_cdn_wins_bot_is_addon():
    # a bot behind a netblock-evidenced CDN: the CDN is primary, bot an add-on
    a = _att({"server": "cloudflare", "cf-ray": "abc", "x-datadome": "p"},
             ips=["104.18.0.10"])
    assert a["vendor"] == "cloudflare"
    assert "datadome" in _vendors(a.get("related") or [])


def test_addon_outranks_bare_origin():
    # datadome (front-line defence) + nginx (origin) -> datadome primary, nginx layer
    a = _att({"x-datadome": "p", "server": "nginx"})
    assert a["vendor"] == "datadome"
    assert "nginx" in _vendors(a.get("layers") or [])


def test_two_bots_do_not_make_an_edge_ambiguous():
    # two add-ons both matched via headers, no edge: still ATTRIBUTED (strongest
    # add-on), never AMBIGUOUS, and the other add-on is in related.
    a = _att({"x-datadome": "p", "x-kpsdk-ct": "y"})
    assert a["state"] == "ATTRIBUTED"
    assert a["vendor"] in ("datadome", "kasada")
    assert {"datadome", "kasada"} == {a["vendor"], *_vendors(a.get("related") or [])}


def test_addon_schema_flag_present():
    from w4f.vendors import VENDORS
    assert VENDORS["datadome"].get("addon") is True
    # a CDN is not an add-on
    assert not VENDORS["cloudflare"].get("addon")
