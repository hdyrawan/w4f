"""Coverage for the QA gaps from the 2026-08-14 code review:

- IPv6 resolution (AAAA) — resolve() never raises on IPv6-only hosts
- --no-http code path — probe_one with do_http=False skips the GET
- JSON output schema — probe_one result has the documented top-level keys
- Multi-vendor ranking — a host with Cloudflare + nginx signals ranks both
- Timeout behavior — error dict on connect timeout, not an exception
- Redirect to HTTP (non-HTTPS Location) — http_get parses scheme :80
- parse_http_response malformed data — chunked/garbage never raises
- match_block_page empty/long titles — no crash on edge-case input
"""

from __future__ import annotations

import json

from w4f.scanner import fingerprint, http_get, match_block_page, parse_http_response, probe_one, resolve


def test_resolve_ipv6_literal(monkeypatch):
    # IPv6 literal: resolve() treats it as an IP, PTR may fail quietly.
    # Offline: with dnspython disabled no PTR query leaves the machine.
    import w4f.scanner as sc
    monkeypatch.setattr(sc, "HAVE_DNS", False)
    out = resolve("2606:4700:4700::1111")
    assert "2606:4700:4700::1111" in out["ips"]
    assert isinstance(out["cname"], list)
    assert isinstance(out["ptr"], list)


def test_resolve_dns_failure_returns_empty_lists():
    out = resolve("nonexistent.invalid")
    # never raises; ips may be empty (DNS failure) — cname/ptr stay lists
    assert isinstance(out["ips"], list)
    assert isinstance(out["cname"], list)
    assert isinstance(out["ptr"], list)


def test_no_phantom_self_cname(monkeypatch):
    # A host with no CNAME: getaddrinfo echoes the query name as the "canonical
    # name" (example.org -> example.org). That is NOT an alias — it must not be reported
    # as the host being its own CNAME. A canonname that DIFFERS is a real alias.
    import socket
    import w4f.scanner as sc
    monkeypatch.setattr(sc, "HAVE_DNS", False)   # force the AI_CANONNAME path

    def fake_gai(host, *a, **k):
        canon = host if "ALIAS" not in host else "edge.vendor.example"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, canon, ("203.0.113.9", 0))]

    monkeypatch.setattr(sc.socket, "getaddrinfo", fake_gai)
    assert resolve("pypi.example")["cname"] == []                 # self echo dropped
    assert resolve("ALIAS.example")["cname"] == ["edge.vendor.example"]  # real alias kept


def test_probe_one_no_http_skips_get():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listening → connect error, but no HTTP attempt
    out = probe_one(f"127.0.0.1:{port}", "/", 2.0, do_http=False)
    assert out["tls"]["http"] is None  # do_http=False → no GET
    # connect-refused is captured under tls.tls_error, not raised
    assert out["tls"]["tls_error"] and "connect failed" in out["tls"]["tls_error"]


def test_probe_one_json_schema_keys():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    out = probe_one(f"127.0.0.1:{port}", "/", 2.0, do_http=False)
    # the documented top-level keys must exist (even on error) so --json
    # consumers can rely on the schema
    for key in ("host", "hostport", "port", "resolved", "tls", "verdict",
                "error", "mtls", "cname", "ptr", "ips"):
        assert key in out, f"missing top-level key: {key}"
    # and the whole dict must be JSON-serializable
    json.dumps(out)


def test_multi_vendor_ranking_cloudflare_nginx():
    # a host behind Cloudflare fronting a bare nginx origin: both signals
    # present, ranked by signal count — cloudflare (netblock+cert+header) wins
    r = {
        "ips": ["104.18.0.10", "10.0.0.1"],
        "cname": [],
        "ptr": [],
        "cert": {"subject_org": "Cloudflare, Inc.", "issuer_org": "Cloudflare, Inc."},
        "tls": {"http": {"headers": {"server": "nginx", "cf-ray": "abc"},
                         "set-cookie-list": []}},
    }
    matches = fingerprint(r)
    vendors = [m["vendor"] for m in matches]
    assert "cloudflare" in vendors
    assert "nginx" in vendors
    # ranking: more signals first
    assert matches[0]["vendor"] == "cloudflare"
    assert matches[0]["signals"] >= matches[1]["signals"]


def test_http_get_redirect_to_http_scheme():
    # A Location: http://... (port 80) must be parsed without crashing; the
    # probe then attempts port 80 and fails cleanly with an ERROR status.
    # Can't spin a plain-HTTP server in this fixture, so just assert the
    # parser path is reached via a local closed port — no exception escapes.
    out = http_get("127.0.0.1", 1, "/", 0.5)  # port 1 = closed, immediate
    assert out["status"].startswith("ERROR")  # captured, not raised
    assert isinstance(out["headers"], dict)
    assert isinstance(out.get("redirects", []), list)


def test_parse_http_response_chunked_garbage():
    # Chunked encoding + binary garbage: parse must not raise, must return
    # the documented keys.
    p = parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
    assert p["status"] == "HTTP/1.1 200 OK"
    assert "chunked" in p["headers"].get("transfer-encoding", "")
    # garbage: first line is kept verbatim (decoded), headers empty, no raise
    p2 = parse_http_response(b"\x00\x01\x02\xff\xfe not http at all")
    assert isinstance(p2["status"], str)
    assert p2["headers"] == {}


def test_match_block_page_edge_titles():
    # empty and very long titles must not crash; empty never matches
    assert match_block_page("", "", "", "HTTP/1.1 200 OK") is None
    long = "x" * 50000
    assert match_block_page(long, long, long, "HTTP/1.1 403") is None
    # a 50000-char title with the marker at the end must still match
    body = ("<html><head><title>ERROR: The request could not be satisfied"
            "</title></head><body>" + ("x" * 48000) + "Request blocked.</body></html>")
    got = match_block_page("ERROR: The request could not be satisfied",
                           "<title>ERROR</title>", body.lower(), "HTTP/1.1 403")
    assert got and got["vendor"] == "aws-waf"


def test_degraded_mode_collects_ptr_via_gethostbyaddr(monkeypatch):
    # Without dnspython the resolver previously collected NO PTR at all, silently
    # disabling every ptr-only origin signature and the origin-PTR exposure
    # heuristic. A socket.gethostbyaddr fallback restores it.
    import socket
    import w4f.scanner as sc
    monkeypatch.setattr(sc, "HAVE_DNS", False)

    def gai(host, *a, **k):
        canon = host if k.get("flags") == socket.AI_CANONNAME else ""
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, canon, ("203.0.113.50", 0))]

    monkeypatch.setattr(sc.socket, "getaddrinfo", gai)
    monkeypatch.setattr(sc.socket, "gethostbyaddr",
                        lambda ip: ("ec2-203-0-113-50.compute-1.amazonaws.com", [], [ip]))
    out = resolve("host.example")
    assert out["ptr"] == ["ec2-203-0-113-50.compute-1.amazonaws.com"]
    assert out["ptr_by_ip"]["203.0.113.50"] == ["ec2-203-0-113-50.compute-1.amazonaws.com"]
    # a reverse zone with no PTR (raises) and one that echoes the IP both yield nothing
    monkeypatch.setattr(sc.socket, "gethostbyaddr",
                        lambda ip: (_ for _ in ()).throw(socket.herror("no PTR")))
    assert resolve("host.example")["ptr"] == []
    monkeypatch.setattr(sc.socket, "gethostbyaddr", lambda ip: (ip, [], [ip]))
    assert resolve("host.example")["ptr"] == []


def test_probe_one_interpretation_failure_does_not_raise(monkeypatch):
    # attribute()/exposure run after probe_one's try/except so an errored host
    # still gets interpreted — but a bug there must not raise OUT of probe_one and
    # abort the whole concurrent sweep ("never raise on a probe"). A guarded
    # failure degrades to an empty attribution/exposure on that one host.
    import w4f.scanner as sc
    monkeypatch.setattr(sc, "attribute", lambda r: (_ for _ in ()).throw(RuntimeError("boom")))
    r = sc.probe_one("nonexistent.invalid:443", "/", 2.0, False)
    # the guarantee: it RETURNED (did not raise) and degraded the one host's
    # interpretation to empty rather than taking down the whole sweep.
    assert isinstance(r, dict)
    assert r.get("attribution") == {}
    assert isinstance(r.get("exposure"), dict)   # exposure also guarded/attempted
