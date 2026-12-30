"""Coverage additions (v0.12.0): fortiweb-cloud CNAME, apisix, edgenext,
azure-static-web-apps. Each signal has a positive and a negative case.

All four were surfaced as "unknown edge" by a passive sweep of diverse public
hosts and promoted on a distinctive, vendor-owned signal (a delegation CNAME,
or the gateway's default Server token)."""

from w4f.attribution import attribute
from w4f.scanner import fingerprint


def _probe(headers=None, cname=(), ips=("203.0.113.9",)):
    r = {"host": "h", "hostport": "h:443", "port": 443, "ips": list(ips),
         "cname": list(cname), "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers or {},
                          "set-cookie-list": []}}}
    r["verdict"] = fingerprint(r)
    return [m["vendor"] for m in r["verdict"]]


# --- Apache APISIX (gateway) ------------------------------------------------
def test_apisix_server_token_matches():
    assert "apisix" in _probe({"server": "APISIX/3.14.1"})
    assert "apisix" in _probe({"server": "APISIX"})  # tokens off -> bare name


def test_apisix_does_not_overmatch():
    assert "apisix" not in _probe({"server": "nginx"})
    # the token is start-anchored: a server merely mentioning apisix later is not it
    assert "apisix" not in _probe({"server": "my-proxy (apisix upstream)"})


# --- EdgeNext (CDN) ---------------------------------------------------------
def test_edgenext_cname_matches():
    assert "edgenext" in _probe(cname=["abcd.edgenext.com.cname.edgenextcname.com"])


def test_edgenext_cname_negative():
    assert "edgenext" not in _probe(cname=["foo.example.com"])
    assert "edgenext" not in _probe(cname=["edgenext.com"])  # vendor site, not the delegation domain
    # domain-boundary anchored: a registrable lookalike must not match
    assert "edgenext" not in _probe(cname=["x.notedgenextcname.com"])


# --- Azure Static Web Apps (platform) ---------------------------------------
def test_azure_static_web_apps_cname_matches():
    assert "azure-static-web-apps" in _probe(cname=["calm-forest-0a1b2c3d4.5.azurestaticapps.net"])


def test_azure_static_web_apps_negative():
    assert "azure-static-web-apps" not in _probe(cname=["something.azurewebsites.net"])
    assert "azure-static-web-apps" not in _probe(cname=["x.myazurestaticapps.net"])


# --- FortiWeb Cloud CNAME (extends the fortiweb WAF signature) ---------------
def test_fortiweb_cloud_cname_matches():
    assert "fortiweb" in _probe(cname=["acme.com.P1234567890.fortiwebcloud.net"])


def test_fortiweb_cname_negative():
    assert "fortiweb" not in _probe(cname=["acme.com.cdn.example.net"])
    # registrable and suffix lookalikes of the WAF delegation domain must not match
    assert "fortiweb" not in _probe(cname=["x.myfortiwebcloud.net"])
    assert "fortiweb" not in _probe(cname=["x.fortiwebcloud.net.attacker.example"])
