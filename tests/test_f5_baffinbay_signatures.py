"""F5 cookie case-sensitivity fix + Baffin Bay Networks edge.

The engine matches cookies case-SENSITIVELY (headers get re.I, cookies do not),
so the old lowercase `^bigipserver` / `^F5_` rules silently missed F5's real
cookies (`BIGipServer…`, `f5_cspm`) — a trap-#6 "ships but never fires" bug on a
major vendor. These pin the case-insensitive fix and the new Baffin Bay signature
(found in the same cookie/header case-audit)."""

from w4f.scanner import fingerprint
from w4f.attribution import attribute


def _r(headers=None, cookies=None):
    return {"cname": [], "ips": [], "tls": {"http": {
        "headers": headers or {}, "set-cookie-list": cookies or []}}}


def _has(result, vendor):
    return any(m["vendor"] == vendor for m in fingerprint(result))


# --- F5 cookie case fix ---------------------------------------------------

def test_bigipserver_real_mixedcase_cookie_matches_f5():
    # the canonical F5 persistence cookie is BIGipServer<pool> — mixed case.
    ck = "BIGipServer~example-pool~vs_app_443=rd11o00000000000000000000ffff0a;path=/"
    assert _has(_r(cookies=[ck]), "f5")


def test_f5_lowercase_cspm_cookie_matches_f5():
    assert _has(_r(cookies=["f5_cspm=1234;;"]), "f5")


def test_f5_ltm_surfaces_above_origin_as_edge():
    # BIG-IP LTM in front of an Apache origin: F5 is the edge, Apache a layer.
    r = _r(headers={"server": "Apache"}, cookies=["BIGipServerpool_x=rd5o00;path=/"])
    a = attribute(dict(r, verdict=fingerprint(r)))
    assert a["state"] == "ATTRIBUTED" and a["vendor"] == "f5" and a["role"] == "edge"
    assert "apache" in [c["vendor"] for c in a.get("layers", [])]


def test_f5_ts_cookie_still_matches_after_reorder():
    # the TS cookie (unchanged) must still fire — guards the index-3 reference.
    assert _has(_r(cookies=["TS01234567=0123456789abcdef0123456789abcdef"]), "f5")


def test_unrelated_cookie_does_not_match_f5():
    for ck in ("JSESSIONID=abc", "ARRAffinity=q", "bigiposaurus=1"):
        assert not _has(_r(cookies=[ck]), "f5"), ck


# --- Baffin Bay Networks edge --------------------------------------------

def test_baffinbay_server_header_attributes_edge():
    r = _r(headers={"server": "baffin-bay-inlet"})
    a = attribute(dict(r, verdict=fingerprint(r)))
    assert a["state"] == "ATTRIBUTED" and a["vendor"] == "baffinbay" and a["role"] == "edge"


def test_baffinbay_header_is_exact_not_substring():
    # the rule is ^baffin-bay-inlet$ — must not fire on an unrelated server.
    assert not _has(_r(headers={"server": "nginx"}), "baffinbay")
    assert not _has(_r(headers={"server": "baffin-bay-inlet-proxy/2"}), "baffinbay")


def test_baffinbay_outranks_inner_affinity_cookies():
    # multi-tier host: Baffin Bay proxy answers (exclusive server header) with an
    # Azure App Gateway + F5 LTM behind it. Baffin Bay is the edge; the inner
    # load balancers are weaker alternatives, not the primary.
    r = _r(headers={"server": "baffin-bay-inlet"},
           cookies=["ApplicationGatewayAffinity=d;path=/", "BIGipServerp=rd1o0;path=/"])
    a = attribute(dict(r, verdict=fingerprint(r)))
    assert a["vendor"] == "baffinbay" and a["state"] == "ATTRIBUTED"
    alts = {x["vendor"] for x in a.get("alternatives", [])}
    assert "azure-appgw" in alts and "f5" in alts
