"""Azure Application Gateway (L7 WAF edge) sets its own session-affinity cookie
(ApplicationGatewayAffinity[CORS]) while forwarding the backend's Server header —
so the cookie, not the rare server marker, is the common distinctive signal."""

from w4f.scanner import fingerprint
from w4f.attribution import attribute, role_of


def _r(headers=None, cookies=None):
    return {"cname": [], "ips": [], "tls": {"http": {
        "headers": headers or {}, "set-cookie-list": cookies or []}}}


def test_affinity_cookie_matches_appgw():
    for ck in ("ApplicationGatewayAffinity=abc123",
               "ApplicationGatewayAffinityCORS=def456"):
        m = next((m for m in fingerprint(_r(cookies=[ck])) if m["vendor"] == "azure-appgw"), None)
        assert m and role_of(m) == "edge", ck


def test_appgw_edge_surfaces_above_backend_origin():
    # App Gateway in front of an IIS backend: the WAF edge is primary, IIS a layer
    r = _r(headers={"server": "Microsoft-IIS/10.0"},
            cookies=["ApplicationGatewayAffinity=abc", "ASP.NET_SessionId=x"])
    a = attribute(dict(r, verdict=fingerprint(r)))
    assert a["state"] == "ATTRIBUTED" and a["vendor"] == "azure-appgw" and a["role"] == "edge"
    assert "iis" in [c["vendor"] for c in a.get("layers", [])]


def test_unrelated_affinity_cookie_not_matched():
    # a different vendor's affinity cookie must not trip App Gateway
    assert fingerprint(_r(cookies=["AWSALB=xyz", "ARRAffinity=q"])) == [] or \
        all(m["vendor"] != "azure-appgw" for m in fingerprint(_r(cookies=["AWSALB=xyz"])))
