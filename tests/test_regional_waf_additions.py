"""Regional WAF additions (v0.14.0) from the third passive sweep: prophaze
(KubeWAF, kubewaf.com delegation CNAME) and cloudrity (Viettel, Server token)."""

from w4f.scanner import fingerprint


def _probe(headers=None, cname=()):
    r = {"host": "h", "hostport": "h:443", "port": 443, "ips": ["203.0.113.9"],
         "cname": list(cname), "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False,
                 "http": {"status": "HTTP/1.1 200 OK", "headers": headers or {},
                          "set-cookie-list": []}}}
    return [m["vendor"] for m in fingerprint(r)]


def test_prophaze_cname_matches():
    assert "prophaze" in _probe(cname=["ddospro.kubewaf.com"])
    assert "prophaze" in _probe(cname=["petstore1.kubewaf.com"])


def test_prophaze_cname_negative():
    assert "prophaze" not in _probe(cname=["x.notkubewaf.com"])  # boundary-anchored
    assert "prophaze" not in _probe(cname=["foo.example.com"])


def test_cloudrity_server_matches():
    assert "cloudrity" in _probe({"server": "Cloudrity"})


def test_cloudrity_server_negative():
    assert "cloudrity" not in _probe({"server": "nginx"})
    assert "cloudrity" not in _probe({"server": "mycloudrityproxy"})  # start-anchored
