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


def test_cname_trailing_dot_still_matches():
    # a stdlib getaddrinfo canonname is FQDN-with-trailing-dot; a boundary
    # `(?:\s|$)`-anchored CNAME rule must still fire (degraded no-dnspython mode).
    assert "prophaze" in _probe(cname=["ddospro.kubewaf.com."])
    # ...but a true suffix lookalike must still NOT match
    assert "prophaze" not in _probe(cname=["x.kubewaf.com.evil.test"])


def test_stdlib_only_collects_canonname_via_ai_canonname(monkeypatch):
    """Degraded (no-dnspython) mode must request AI_CANONNAME and collect the
    canonical name; without the flag getaddrinfo returns an empty info[3] and
    NO CNAME is gathered, silently disabling every CNAME signature."""
    import socket
    import w4f.scanner as sc

    seen_flags = {}

    def fake_gai(host, port, *args, **kwargs):
        seen_flags["flags"] = kwargs.get("flags", 0)
        # simulate a resolver that returns an FQDN canonname with a trailing dot
        return [(socket.AF_INET, socket.SOCK_STREAM, 6,
                 "ddospro.kubewaf.com.", ("203.0.113.9", 0))]

    monkeypatch.setattr(sc, "HAVE_DNS", False)
    monkeypatch.setattr(sc.socket, "getaddrinfo", fake_gai)
    out = sc.resolve("www.prophaze.com")
    assert seen_flags["flags"] & socket.AI_CANONNAME, "AI_CANONNAME must be requested"
    assert "ddospro.kubewaf.com" in out["cname"]  # collected and trailing-dot stripped
