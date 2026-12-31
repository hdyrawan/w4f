"""Regression tests from the full-codebase review (security + correctness)."""
import ipaddress

import pytest

from w4f.scanner import (_is_internal_literal, _required_signals_ok,
                         parse_http_response, sanitize_text)
from w4f.report import csv_doc
from w4f.cli import main


def test_requires_netblock_positive_and_negative():
    rules = {"requires": [{"kind": "netblock", "nets": ["10.0.0.0/8"]}]}
    args = ({}, [], "", "", "")
    assert _required_signals_ok(rules, *args, ["10.1.2.3"])
    assert not _required_signals_ok(rules, *args, ["11.1.2.3"])
    # v6 address vs v4 net must not raise or match
    assert not _required_signals_ok(rules, *args, ["2001:db8::1"])


def test_control_chars_stripped_from_response():
    r = parse_http_response(
        b"HTTP/1.1 200 OK\r\nServer: a\x1b[2Jb\r\n\r\n<title>x\x1b]0;p\x07</title>")
    assert "\x1b" not in r["headers"]["server"]
    assert "\x1b" not in r["title"] and "\x07" not in r["title"]
    assert sanitize_text("ok\ttab") == "ok tab"


def test_control_chars_stripped_from_cname_ptr_stdlib_resolver(monkeypatch):
    # CNAME/PTR are remote-controlled DNS text. The stdlib resolver fallbacks
    # (getaddrinfo AI_CANONNAME for CNAME, gethostbyaddr for PTR) hand back the C
    # string verbatim, so a hostile zone could smuggle ANSI/control bytes to the
    # terminal. resolve() sanitizes them at ingest, like headers/cert/title.
    import socket as _s
    import w4f.scanner as sc
    HOSTILE = "\x1b[31mPWNED\x1b[0m.evil\x00.example"
    monkeypatch.setattr(sc, "HAVE_DNS", False)         # force the stdlib path

    def fake_gai(host, port, *a, **k):
        if k.get("flags", 0) & _s.AI_CANONNAME:        # the CNAME canonname lookup
            return [(_s.AF_INET, _s.SOCK_STREAM, 0, HOSTILE, ("203.0.113.5", 0))]
        return [(_s.AF_INET, _s.SOCK_STREAM, 0, "", ("203.0.113.5", 0))]

    monkeypatch.setattr(sc.socket, "getaddrinfo", fake_gai)
    monkeypatch.setattr(sc.socket, "gethostbyaddr", lambda ip: (HOSTILE, [], [ip]))

    out = sc.resolve("host.example.com")
    names = (out["cname"] + out["ptr"]
             + [n for ns in out["ptr_by_ip"].values() for n in ns])
    assert names, "expected the stdlib fallbacks to collect a cname and ptr"
    for n in names:
        assert "\x1b" not in n and "\x00" not in n, f"control byte survived: {n!r}"


def test_csv_formula_injection_neutralised():
    out = csv_doc([{"host": "a", "port": 443, "error": "=HYPERLINK(\"x\")"}])
    assert "'=HYPERLINK" in out


def test_csv_formula_injection_with_leading_whitespace_neutralised():
    # sanitize_text folds a leading tab to a space; importers that trim-then-eval
    # would still run " =cmd", so the formula guard must look past leading space.
    from w4f.report import _csv_safe
    assert _csv_safe("\t=HYPERLINK(1)").startswith("'")
    assert _csv_safe("  @SUM(A1)").startswith("'")
    assert not _csv_safe("normal value").startswith("'")


def test_csv_nul_byte_does_not_abort_output():
    # A NUL (\x00) is unescapable by the stdlib csv writer in every quoting mode
    # ("need to escape, but no escapechar set"), so one host carrying one in any
    # field used to crash the whole --csv. csv_doc must strip it, not raise.
    out = csv_doc([
        {"host": "a\x00b.example", "port": 443, "error": "x\x00y"},
        {"host": "ok.example", "port": 443, "error": None},
    ])
    assert "\x00" not in out          # stripped, not written
    assert "ok.example" in out        # the whole document still renders


def test_internal_literal():
    assert _is_internal_literal("169.254.169.254")
    assert _is_internal_literal("127.0.0.1")
    assert _is_internal_literal("localhost")
    assert not _is_internal_literal("example.com")
    assert not _is_internal_literal("8.8.8.8")


@pytest.mark.parametrize("argv", [["--workers", "0"], ["--timeout", "0"],
                                  ["--path", "/a b"], ["--path", "x"]])
def test_cli_rejects_bad_args(argv):
    with pytest.raises(SystemExit):
        main(["--target", "example.com", *argv])


def test_split_hostport_forms():
    from w4f.scanner import split_hostport, host_header
    assert split_hostport("a.example.com") == ("a.example.com", 443)
    assert split_hostport("a.example.com:8443") == ("a.example.com", 8443)
    assert split_hostport("2001:db8::1") == ("2001:db8::1", 443)
    assert split_hostport("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert split_hostport("a.example.com:notaport") == ("a.example.com", 443)
    # an out-of-range or int()-unsafe port falls back to the default, never
    # raises (isdigit is True for superscripts and overlong digit strings that
    # int() rejects). Bracketed out-of-range port is range-checked too.
    assert split_hostport("a.example.com:99999") == ("a.example.com", 443)
    assert split_hostport("a.example.com:\u00b2") == ("a.example.com", 443)
    assert split_hostport("a.example.com:" + "9" * 5000) == ("a.example.com", 443)
    assert split_hostport("[2001:db8::1]:99999") == ("2001:db8::1", 443)
    assert host_header("a.example.com", 443) == "a.example.com"
    assert host_header("a.example.com", 8443) == "a.example.com:8443"
    assert host_header("2001:db8::1", 8443) == "[2001:db8::1]:8443"


def test_valid_port_never_raises_on_exotic_digits():
    from w4f.scanner import valid_port
    assert valid_port("443") and valid_port("8443") and valid_port("65535")
    assert not valid_port("0") and not valid_port("65536") and not valid_port("99999")
    assert not valid_port("\u00b2")          # superscript: isdigit True, int() rejects
    assert not valid_port("9" * 5000)        # over int()'s 4300-char limit
    assert not valid_port("abc") and not valid_port("")


def test_throttle_domain_groups_siblings():
    from w4f.cli import Throttle
    t = Throttle(1.0)
    t.bump("a.example.com")
    assert t.delay_for("b.example.com:8443") == 2.0
    assert t.delay_for("other.org") == 1.0


def _vendors(headers):
    from w4f.scanner import fingerprint
    r = {"tls": {"http": {"status": "HTTP/1.1 200 OK", "headers": headers,
                          "set-cookie-list": []}}, "ips": [], "cname": [], "ptr": []}
    return {m["vendor"] for m in fingerprint(r)}


def test_huawei_and_shape_header_rules_are_anchored():
    assert "huawei-cloud-cdn" in _vendors({"x-hcs-proxy-type": "1"})
    assert "huawei-cloud-cdn" not in _vendors({"x-hcs-proxy-type": "v12"})
    assert "shape-security" in _vendors({"server": "shape"})
    assert "shape-security" not in _vendors({"server": "reshaper"})


def test_markdown_escapes_server_text_and_keeps_evidence_on_error():
    from w4f.report import md_doc
    r = {"hostport": "a:443", "error": "x | <b>y</b>\nz",
         "verdict": [{"vendor": "cloudflare", "confidence": 50, "evidence": ["cname: c"]}],
         "interception": {"by": "fortinet"}}
    out = md_doc([r])
    assert "<b>" not in out and "x \\| &lt;b&gt;" in out
    assert "cloudflare" in out.split("## Per-host detail")[1]
    assert "INTERCEPTED" in out


def test_lone_newline_in_header_cannot_forge_lines():
    r = parse_http_response(b"HTTP/1.1 200 OK\r\nServer: a\nX-Evil: 1\r\n\r\n")
    assert "\n" not in r["headers"]["server"]


def _run(headers=None, cname=()):
    from w4f.scanner import fingerprint
    r = {"tls": {"http": {"status": "HTTP/1.1 200 OK", "headers": headers or {},
                          "set-cookie-list": []}},
         "ips": [], "cname": list(cname), "ptr": []}
    return {m["vendor"] for m in fingerprint(r)}


def test_s3_response_does_not_claim_aws_waf():
    v = _run({"x-amz-request-id": "ABC", "server": "AmazonS3"})
    assert "aws-s3" in v and "aws-waf" not in v


def test_s3_does_not_fire_on_shared_x_amz_request_id():
    # x-amz-request-id is sent by every S3-API-compatible store (MinIO, Spaces,
    # Wasabi, Ceph …); only Server: AmazonS3 / the s3…amazonaws.com CNAME is S3.
    assert "aws-s3" not in _run({"server": "MinIO", "x-amz-request-id": "ABC"})
    assert "aws-s3" not in _run({"x-amz-request-id": "ABC"})
    assert "aws-s3" in _run({"server": "AmazonS3"})


def test_tencent_edgeone_cname_needs_a_tencent_domain():
    # an `edgeone.<anything>` label is not Tencent EdgeOne (a company can name its
    # own edge subdomain "edgeone") — must not carry a HARD-category attribution.
    assert "tencent-edgeone" not in _run(cname=["edgeone.mycompany.com"])
    assert "tencent-edgeone" not in _run(cname=["www.edgeone.io"])
    assert "tencent-edgeone" in _run(cname=["x.eo.dnse4.com"])
    assert "tencent-edgeone" in _run(cname=["foo.dnsv1.com.cn"])


def test_jd_cloud_cname_needs_the_gslb_subdomain():
    assert "jd-cloud" not in _run(cname=["foo.qianxun.com"])
    assert "jd-cloud" in _run(cname=["www.example.com.gslb.qianxun.com"])


def test_sakura_cname_needs_the_gslb_label_not_bare_hosting():
    # a plain *.sakura.ne.jp is Sakura rental hosting (an origin), not the CDN edge
    assert "sakura" not in _run(cname=["www.customer.sakura.ne.jp"])
    assert "sakura" in _run(cname=["site-1.gslb12.sakura.ne.jp"])


def test_aws_s3_cname_does_not_span_separate_cnames():
    assert "aws-s3" not in _run(cname=["a.s3-b.example.net", "x.elb.amazonaws.com"])
    assert "aws-s3" in _run(cname=["bucket.s3.us-east-1.amazonaws.com"])


def test_cloudflare_cname_needs_cloudflare_domain():
    assert "cloudflare" in _run(cname=["x.cdn.cloudflare.net"])
    assert "cloudflare" not in _run(cname=["cloudflare-docs.example.org"])


def test_fastly_cname_is_not_a_wix_signal():
    v = _run(cname=["x.global.prod.fastly.net"])
    assert "fastly" in v and "pepyaka" not in v
    assert "pepyaka" in _run(cname=["x.wixdns.net"])


def test_squarespace_cname_bounded():
    assert "squarespace" in _run(cname=["ext-cust.squarespace.com"])
    assert "squarespace" not in _run(cname=["squarespace.example.org"])


def test_sarif_uri_valid_and_old_trees_render():
    import json
    from w4f.report import fmt_summary_table, sarif_doc
    doc = json.loads(sarif_doc([{"host": "2001:db8::1", "port": 8443}]))
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "https://[2001:db8::1]:8443/"
    assert fmt_summary_table([{"host": "a.example", "port": 443}])  # no hostport key


def test_evidence_split_flagged_on_redirect(tls_server, monkeypatch):
    from w4f import scanner
    srv = tls_server()
    monkeypatch.setattr(scanner, "tls_probe", lambda *a, **k: {
        "port": srv.port, "tls_version": "TLSv1.3", "mtls": False,
        "http": {"status": "HTTP/1.1 200 OK", "headers": {}, "set-cookie-list": [],
                 "redirects": ["https://www.example.net/"], "final_host": "www.example.net"}})
    r = scanner.probe_one(f"127.0.0.1:{srv.port}", "/", 3.0, True)
    assert r["evidence_split"]["http_host"] == "www.example.net"


def test_fingerprint_host_port_handling(monkeypatch):
    import w4f
    seen = []
    import w4f.scanner as sc
    monkeypatch.setattr(sc, "probe_one", lambda hp, *a, **k: seen.append(hp) or {})
    w4f.fingerprint_host("a.example.com")
    w4f.fingerprint_host("a.example.com:8443")
    w4f.fingerprint_host("a.example.com:8443", port=9000)
    w4f.fingerprint_host("2001:db8::1", port=8443)
    w4f.fingerprint_host("2001:db8::1")
    assert seen == ["a.example.com:443", "a.example.com:8443", "a.example.com:9000",
                    "[2001:db8::1]:8443", "[2001:db8::1]:443"]


@pytest.mark.parametrize("flag,content", [
    ("--target-json", "{not json"), ("--target-json", None), ("--target-file", None)])
def test_bad_target_file_is_exit_2(tmp_path, flag, content):
    p = tmp_path / "t.json"
    if content is not None:
        p.write_text(content)
    assert main([flag, str(p)]) == 2


def test_hostile_server_text_never_reaches_result_tree(tls_server):
    """End to end: ESC / BEL / lone-LF bytes from a real (local) server must be
    gone from the whole result tree, not just from the parser output."""
    import json
    from w4f.scanner import probe_one
    srv = tls_server(headers=["Server: a\x1b[2Jb\x07", "X-Evil: v\x1b]0;pwn\x07"],
                     body=b"<title>t\x1b[31m</title>")
    out = probe_one(f"127.0.0.1:{srv.port}", "/", 5.0, True)
    dumped = json.dumps(out, default=str)
    assert "\\u001b" not in dumped and "\\u0007" not in dumped


def test_redirect_to_internal_address_refused(tls_server, monkeypatch):
    """A public-looking target redirecting at an internal IP literal is not
    followed (SSRF guard). The loopback test server stands in for the public
    host; only the metadata address counts as internal here."""
    from w4f import scanner
    monkeypatch.setattr(scanner, "_is_internal_literal", lambda h: h == "169.254.169.254")
    srv = tls_server(status="HTTP/1.1 302 Found",
                     headers=["Location: https://169.254.169.254/latest/meta-data/"])
    out = scanner.http_get("127.0.0.1", srv.port, "/", 5.0)
    assert out["status"].startswith("ERROR: redirect to internal address refused")
    assert out["final_host"] == "127.0.0.1"
    assert scanner.classify_error(out["status"]) == "redirect"


def test_tencent_shared_cnames_do_not_triple_tie():
    from w4f.attribution import attribute
    from w4f.scanner import fingerprint
    def run(cname):
        r = {"tls": {"http": {"status": "HTTP/1.1 200 OK", "headers": {}, "set-cookie-list": []}},
             "ips": [], "cname": [cname], "ptr": []}
        r["verdict"] = fingerprint(r)
        return {m["vendor"] for m in r["verdict"]}, attribute(r)["state"]
    v, state = run("x.tencentcs.com")
    assert v == {"tencent-cdn"} and state == "ATTRIBUTED"
    v, state = run("host.example.com.eo.dnse4.com")
    assert v == {"tencent-edgeone"} and state == "ATTRIBUTED"
    assert "tencent-gateway" not in run("x.dnsv1.com")[0]


def test_row2_full_width_label_keeps_a_separator():
    # "EXPOSURE" is exactly the 8-wide label field, so a naive f"{label:<8}" left
    # it butting against the value ("EXPOSUREPROTECTED"). A separator is required.
    from w4f.report import _row2
    out = _row2("EXPOSURE", "PROTECTED — x")
    assert "EXPOSUREPROTECTED" not in out
    assert "EXPOSURE PROTECTED" in out
    # shorter labels still align (value column unchanged)
    assert _row2("ORIGIN?", "y") == "  ORIGIN? y"
    assert _row2("note", "z") == "  note    z"


def test_exposure_line_has_space_after_label():
    from w4f.report import _exposure_lines
    r = {"exposure": {"exposure": "PROTECTED", "reason": "in range",
                      "confirmed_by": "block-page (passive)"}}
    line = "".join(_exposure_lines(r))
    assert "EXPOSUREPROTECTED" not in line


def test_status_pseudo_header_parses_without_reason_phrase():
    # A valid "HTTP/1.1 403" (no reason phrase) must still expose _status, or an
    # aws-waf/CloudFront 403 is silently missed while status_is_blocking (which
    # splits on whitespace) still gates the block path. The two must agree.
    import re
    from w4f.scanner import status_is_blocking, _BLOCKING_STATUS
    for line in ("HTTP/1.1 403 Forbidden", "HTTP/1.1 403", "HTTP/2 503",
                 "HTTP/1.1 418 I'm a teapot", "HTTP/1.1 401 Unauthorized",
                 "HTTP/1.1 200 OK"):
        m = re.search(r"\s(\d{3})(?:\s|$)", line)       # the fingerprint() pseudo-header regex
        assert m, line
        # the pseudo-header extraction and the whitespace-split gate must agree on
        # whether the status blocks — judged against the PRODUCTION set (which
        # includes 418/419/494/501 and excludes 401), not a hand-rolled copy.
        assert status_is_blocking(line) == (m.group(1) in _BLOCKING_STATUS)
    # concrete guards against set drift: 418 blocks, 401 does not
    assert status_is_blocking("HTTP/1.1 418 x")
    assert not status_is_blocking("HTTP/1.1 401 Unauthorized")


def test_md_escapes_markdown_link_and_image_injection():
    from w4f.report import _md
    # hostile cert/header text must not render as a clickable link or a remote
    # image beacon (SSRF-on-render); escaping the brackets neutralises both.
    assert _md("[click](https://attacker.example)") == "\\[click\\](https://attacker.example)"
    assert _md("![p](https://attacker.example/x.png)") == "!\\[p\\](https://attacker.example/x.png)"
    # ordinary text with brackets is still readable (renders as literal brackets)
    assert _md("ClientHello [TLS1.3]") == "ClientHello \\[TLS1.3\\]"


def test_sanitize_text_strips_bidi_and_zero_width():
    # A cert field is real Unicode (unlike latin-1 headers), so a hostile issuer
    # could embed a right-to-left override (Trojan-Source) to reorder how its
    # name renders, or a zero-width char to hide a lookalike. sanitize_text drops
    # them (the C0/C1 control strip does not — these are legitimate code points).
    from w4f.scanner import sanitize_text
    out = sanitize_text("GoodCA\u202e moc.liveE\u200b\ufeff\u2066x\u2069")
    assert not any(c in out for c in "\u202e\u200b\ufeff\u2066\u2069")
    assert "GoodCA" in out and "moc.liveE" in out  # visible text preserved


def test_parse_http_response_tolerates_bare_lf():
    # RFC 7230 §3.5: a robust parser accepts bare-LF line endings. A WAF/CDN host
    # that emits "\n\n" instead of "\r\n\r\n" must still yield its headers,
    # cookies and title — otherwise it silently fingerprints as "unknown edge"
    # (trap #6, "whole fleet looks unprotected"). Bare-LF must parse identically
    # to CRLF.
    from w4f.scanner import parse_http_response
    body = b"<title>Access Denied</title>"
    head_lf = b"HTTP/1.1 403 Forbidden\nServer: nginx\nSet-Cookie: incap_ses=1\n\n"
    head_crlf = b"HTTP/1.1 403 Forbidden\r\nServer: nginx\r\nSet-Cookie: incap_ses=1\r\n\r\n"
    lf, crlf = parse_http_response(head_lf + body), parse_http_response(head_crlf + body)
    assert lf["headers"].get("server") == "nginx"
    assert lf["set-cookie-list"] == ["incap_ses=1"]
    assert lf["title"] == "Access Denied"
    assert (lf["headers"], lf["set-cookie-list"], lf["title"], lf["status"]) == \
           (crlf["headers"], crlf["set-cookie-list"], crlf["title"], crlf["status"])


def test_parse_http_response_skips_empty_header_name():
    # a ":"-only or ":value" header line has no name; it must not land under a ""
    # key in the headers dict (which would leak into --json).
    from w4f.scanner import parse_http_response
    p = parse_http_response(b"HTTP/1.1 200 OK\r\n: emptyname\r\nServer: x\r\n\r\n")
    assert "" not in p["headers"]
    assert p["headers"].get("server") == "x"


def test_valid_ips_early_caps_hostile_hint_list():
    # a hostile HTTPS-RR ipv4hint listing thousands of addresses must not drive an
    # O(n²) dedupe — the 8-cap stops the loop early.
    import time
    from w4f.scanner import _valid_ips
    big = ["1.2.3.%d" % i for i in range(256)] * 50   # 12800 values
    start = time.perf_counter()
    out = _valid_ips(big, 4)
    assert len(out) == 8
    assert (time.perf_counter() - start) < 0.05
