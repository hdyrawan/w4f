"""--header: what may be set, where it is sent, and that its value never comes out.

A scripted TLS layer stands in for the network, so the bytes of every request are
visible and no test needs a certificate or a socket.
"""

from __future__ import annotations

import base64
import html
import json
import logging
import pathlib
import re
import socket
import ssl
from urllib.parse import quote

import pytest

import w4f
from w4f import cli, origincheck, report, scanner
from w4f import request_headers as RH

HOST = "www.example.com"
ORIGIN = "203.0.113.50"
EDGE = "104.16.0.10"                 # inside a cloudflare range
UA = scanner.UA
SECRET = "Tester-9f8e7d6c/<5b&4a>+\"3c\" tail"
FORMATS = ("json", "md", "csv", "sarif", "html", "metrics")


class Net:
    """Scripted servers by the name or address dialled. Records all traffic."""

    def __init__(self, monkeypatch):
        self.replies: dict = {}
        self.sent: list[tuple[str, bytes]] = []
        self.lookups: list[str] = []
        self.untrusted: set[str] = set()     # names whose certificate does not verify
        net = self

        class Tls:
            def __init__(self, host):
                self.host, self.left = host, None

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def close(self):
                pass

            settimeout = setblocking = lambda self, t: None
            version = lambda self: "TLSv1.3"                            # noqa: E731
            cipher = lambda self: ("TLS_AES_128_GCM_SHA256", "", 128)   # noqa: E731
            selected_alpn_protocol = lambda self: "http/1.1"            # noqa: E731
            getpeercert = lambda self, binary_form=False: None          # noqa: E731

            def getpeername(self):
                return (EDGE, 443)

            def sendall(self, data):
                net.sent.append((self.host, data))
                reply = net.replies.get(self.host, b"HTTP/1.1 200 OK\r\n\r\n")
                self.left = reply(data) if callable(reply) else reply

            def recv(self, n):
                chunk, self.left = self.left[:n], self.left[n:]
                return chunk

        class Context:
            set_alpn_protocols = lambda self, p: None                   # noqa: E731

            def __init__(self, verify=False):
                self.verify = verify

            def wrap_socket(self, sock, **kw):
                if self.verify and sock.host in net.untrusted:
                    raise ssl.SSLCertVerificationError("certificate verify failed")
                return sock

        def connect(address, *a, **kw):
            reply = net.replies.get(address[0])
            if isinstance(reply, Exception):
                raise reply
            return Tls(address[0])

        def getaddrinfo(host, *a, **kw):
            net.lookups.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (EDGE, 443))]

        monkeypatch.setattr(scanner, "_connect", connect)
        monkeypatch.setattr(scanner.ssl, "create_default_context", lambda *a, **k: Context(True))
        monkeypatch.setattr(scanner, "_unverified_ctx", Context)
        monkeypatch.setattr(scanner.socket, "getaddrinfo", getaddrinfo)
        monkeypatch.setattr(scanner, "resolve", lambda h, **k: {
            "ips": [EDGE], "ptr": [], "ptr_by_ip": {}, "cname": []})
        monkeypatch.setattr(scanner, "egress_ignores_destination", lambda *a: False)
        # the documentation range stands for a public origin
        internal = scanner._is_internal_literal
        for module in (scanner, origincheck):
            monkeypatch.setattr(module, "_is_internal_literal",
                                lambda a: a != ORIGIN and internal(a))

    def request(self, n=-1) -> str:
        return self.sent[n][1].decode("latin-1")


@pytest.fixture
def net(monkeypatch):
    return Net(monkeypatch)


def rh(*lines):
    return RH.parse_arguments(list(lines))


# --- the bytes of each request ------------------------------------------------

BASE = f"Host: {HOST}\r\nUser-Agent: {UA}\r\n"
TAIL = "Accept: */*\r\nConnection: close\r\n\r\n"
VERIFY = ("GET /?q=%3Cscript%3Everify%28%29%3B%3C%2Fscript%3E"
          "&z=1%27%20OR%20%271%27%3D%271 HTTP/1.1\r\n")
SEND = {
    "get": lambda **k: scanner.http_get(HOST, 443, "/a?b=1", 1.0, **k),
    "verify": lambda **k: scanner.verify_block(HOST, 443, 1.0, **k),
    "ws": lambda **k: scanner.ws_probe(HOST, 443, "/ws", 1.0, **k),
    "grpc": lambda **k: scanner.grpc_probe(HOST, 443, 1.0, **k),
    "origin": lambda **k: scanner.fetch_at(HOST, 443, ORIGIN, 443, "/x", 1.0,
                                           allow_internal=True, **k),
}
WANT = {
    "get": "GET /a?b=1 HTTP/1.1\r\n{base}" + TAIL,
    "verify": VERIFY + "{base}" + TAIL,
    "ws": "GET /ws HTTP/1.1\r\n{base}Upgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    "grpc": "POST /grpc.health.v1.Health/Check HTTP/1.1\r\n{base}"
            "Content-Type: application/grpc\r\nTE: trailers\r\nContent-Length: 5\r\n\r\n"
            "\0\0\0\0\0",
    "origin": "GET /x HTTP/1.1\r\n{base}" + TAIL,
}


@pytest.mark.parametrize("kind", SEND)
def test_without_the_flag_the_bytes_are_unchanged(net, kind):
    assert UA == ("Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36")
    SEND[kind]()
    assert [net.request(i) for i in range(len(net.sent))] == [WANT[kind].format(base=BASE)]


@pytest.mark.parametrize("kind", SEND)
def test_headers_go_on_every_kind_of_request(net, kind):
    SEND[kind](headers=rh("X-Tester: someone", "user-agent: scan/1 (x)", "X-Two:b"))
    base = f"Host: {HOST}\r\nUser-Agent: scan/1 (x)\r\nX-Tester: someone\r\nX-Two: b\r\n"
    assert [net.request(i) for i in range(len(net.sent))] == [WANT[kind].format(base=base)]


def test_the_unverified_retry_carries_them_too(net):
    calls = []

    def reply(data):
        calls.append(data)
        if len(calls) == 1:
            raise OSError("certificate verify failed")
        return b"HTTP/1.1 200 OK\r\n\r\n"
    net.replies[HOST] = reply
    SEND["get"](headers=rh("X-Tester: someone"))
    assert len(calls) == 2 and calls[0] == calls[1] and b"X-Tester: someone" in calls[0]


# --- what may be set ----------------------------------------------------------

BAD_VALUES = ["", "   ", "a\tb", "a\rb", "a\nX-Evil: 1", "a\0b", "a\x7fb", "caf\u00e9", "\u2603"]
BAD_NAMES = ["", "X Token", "X-Token ", " X-Token", "X(Token)", "X\u00e9", "X\n", '"X"']
FORBIDDEN = """Host Connection Keep-Alive Proxy-Connection Content-Length Transfer-Encoding TE
    Trailer Upgrade Expect HTTP2-Settings Content-Type Accept Sec-WebSocket-Key
    Sec-WebSocket-Protocol grpc-timeout Accept-Language Accept-Encoding Range If-None-Match
    If-Range X-HTTP-Method-Override X-Original-URL X-Rewrite-URL Forwarded X-Forwarded-For
    X-Forwarded-Host X-Real-IP Via True-Client-IP CF-Connecting-IP X-Client-IP
    X-Originating-IP X-Cluster-Client-IP Fastly-Client-IP Cookie Proxy-Authorization
    X-Forward-For X-Forwarder-For X-Originally-Forwarded-For X-Real-Host X-Backend-Host
    X-ARR-ClientIP Cache-Control Pragma Fastly-Debug Content-Encoding
    X_Forwarded_For x_real_ip X-Some-Bypass-Token""".split()


@pytest.mark.parametrize("value", BAD_VALUES)
def test_bad_values_are_refused(value):
    with pytest.raises(RH.HeaderError) as e:
        rh("X-Ok: 1", "X-Tester:" + value)
    assert str(e.value).startswith("--header 2: ") and "X-Tester" in str(e.value)


@pytest.mark.parametrize("name", BAD_NAMES)
def test_bad_names_are_refused_and_not_repeated(name):
    with pytest.raises(RH.HeaderError) as e:
        rh(f"{name}: hunter2hunter2")
    assert str(e.value) == "--header 1: not a valid header name"


@pytest.mark.parametrize("name", [v for n in FORBIDDEN for v in (n, n.upper())])
def test_forbidden_headers(name):
    with pytest.raises(RH.HeaderError, match="cannot be set"):
        rh(f"{name}: x")


@pytest.mark.parametrize("name", ["Authorization", "User-Agent", "X-Tester", "X-Acceptance",
                                  "From", "X-Cache-Controller", "X-Iffy", "Rangefinder", "X-Viable"])
def test_allowed_headers(name):
    assert rh(f"{name}: x").names == [name]


def test_the_same_name_twice_is_refused(tmp_path):
    with pytest.raises(RH.HeaderError, match="--header 2: x-tester is given twice"):
        rh("X-Tester: 1", "x-tester: 2")
    (tmp_path / "h").write_text("X-Tester: 1\n")
    with pytest.raises(RH.HeaderError, match="line 1 of the file: X-Tester is given twice"):
        rh("X-Tester: 1", f"@{tmp_path / 'h'}")


def test_file_form(tmp_path):
    f = tmp_path / "headers"
    f.write_bytes(b"\xef\xbb\xbf# who\xc3\xa9 we are\r\n\r\n  \r\nX-Tester: a b\r\nUser-Agent: s/1")
    h = rh(f"@{f}", "X-More: 1")
    assert h.names == ["X-Tester", "User-Agent", "X-More"]
    assert RH.request_lines(h, UA) == "User-Agent: s/1\r\nX-Tester: a b\r\nX-More: 1\r\n"


@pytest.mark.parametrize("content, says", [
    (b"", "holds no header"), (b"# only\n\n", "holds no header"), (b"\xff\xfe", "not UTF-8"),
    (b"X-Ok: 1\nhunter2hunter2\n", "line 2 of the file: expected"),
    (b"hunter2hunter2 x: y", "line 1 of the file: not a valid header name"),
    (b"X-Ok: hunter2\thunter2", "control character"), (b"#" * 70000, "larger than")])
def test_bad_files(tmp_path, content, says):
    f = tmp_path / "hunter2-path"
    f.write_bytes(content)
    with pytest.raises(RH.HeaderError) as e:
        rh(f"@{f}")
    assert says in str(e.value) and "hunter2" not in str(e.value)


def test_size_limits(tmp_path):
    assert rh("X-T: " + "a" * 1024).names == ["X-T"]
    with pytest.raises(RH.HeaderError, match="longer than 1024 characters"):
        rh("X-T: " + "a" * 1025)
    f = tmp_path / "h"
    f.write_text("".join(f"X-{i}: a\n" for i in range(16)))
    assert len(rh(f"@{f}").names) == 16
    with pytest.raises(RH.HeaderError, match="--header 2: more than 16 headers"):
        rh(f"@{f}", "X-More: a")


@pytest.mark.parametrize("path", ["", "/nonexistent/hunter2", "/", "a\0hunter2"])
def test_unreadable_file(path):
    with pytest.raises(RH.HeaderError, match="cannot read the file") as e:
        rh("@" + path)
    assert "hunter2" not in str(e.value)


@pytest.mark.parametrize("argv", [
    ["--header", "hunter2hunter2"], ["--header", "hunter2 x: y"],
    ["--header", "X-Token: hunter2\thunter2"], ["--header", "Cookie: hunter2"],
    ["--header", "X-Token:", "hunter2hunter2"], ["--header", "X-Token: hunter2\u00e9"],
    ["--header=X-Token:", "hunter2"],
    ["--head", "X-Token:", "hunter2"], ["--he=X-Token: hunter2"], ["--header", "-hunter2: x"],
    ["-H", "X-Tok: hunter2"], ["-HX-Tok:hunter2"], ["-H", "hunter2"], ["--headers", "hunter2"],
    ["--Header", "hunter2"], ["--HEADER=hunter2"],
    ["--hea", "hunter2"], ["--hader", "X-Tok: hunter2"], ["--hader=X-Tok:hunter2"], ["--hdr", "X-Tok:9hunter2"],
    ["--header", "X-T: a", "--header", "X-T: hunter2"], ["--header", "@hunter2"],
    ["--header", "X-Token:", "--sort=hunter2"]])
def test_cli_errors_are_one_line_without_the_input(net, capsys, argv):
    try:
        code = cli.main(["--target", HOST, *argv])
    except SystemExit as e:
        code = e.code
    out = capsys.readouterr()
    assert code == 2 and out.out == "" and out.err.count("\n") == 1
    assert "hunter2" not in out.err
    assert net.sent == [] and net.lookups == []


@pytest.mark.parametrize("argv", [["--header", "X-Token:", "-vhunter2"], ["-header", "hunter2"]])
def test_short_flags_run_together_stop_without_the_input(net, capsys, argv):
    # newer argparse releases read the -h in these and show the help instead
    with pytest.raises(SystemExit) as e:
        cli.main(["--target", HOST, *argv])
    out = capsys.readouterr()
    assert e.value.code == 2 or (e.value.code == 0 and out.out.startswith("usage:"))
    assert "hunter2" not in out.out + out.err
    assert net.sent == [] and net.lookups == []


def test_an_unquoted_header_gets_advice(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--target", HOST, "--header", "X-Token:", "hunter2"])
    assert "--header 'Name: value', with the quotes" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [
    ["stray"], ["--target", "a.example.com:8443", "--nope"], ["--target", "2001:db8::1", "--nope"],
    ["--known-origin", "a.example.com:443=203.0.113.1:8443", "--nope"], ["--h"],
    ["--timeout", "https://a.example.com/"], ["--sort", "nope"], ["--html"]])
def test_other_command_lines_keep_their_message(capsys, argv):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    err = capsys.readouterr().err
    assert e.value.code == 2 and "usage: w4f" in err and "not shown" not in err


def test_abbreviations_are_what_they_were(capsys, tmp_path):
    def outcome(flag):
        try:
            args = cli.build_parser().parse_args([flag, str(tmp_path / "x")])
            return "html" if args.html else "header"
        except SystemExit as e:
            out = capsys.readouterr()
            return "help" if e.code == 0 and "usage: w4f" in out.out else (
                "ambiguous" if "could match --help, --html" in out.err else "error")
    assert [outcome(f"--{'header'[:n]}") for n in range(1, 7)] == [
        "ambiguous", "help", "error", "error", "error", "header"]
    assert [outcome(f"--{'help'[:n]}") for n in range(2, 5)] == ["help"] * 3
    assert [outcome(f"--{'html'[:n]}") for n in range(2, 5)] == ["html"] * 3


@pytest.mark.parametrize("bad", [
    "X-A: hunter2", ["X-A: hunter2"], [("X-A",)], [("X-A", 1)], {"Host": "hunter2"}, 7, [b"ab"],
    ["ab"], "", {"X-A": "hunter2\n"}, [("X-A", "1"), ("x-a", "hunter2")]])
def test_python_api_refuses_before_any_traffic(net, monkeypatch, bad):
    monkeypatch.setattr(scanner, "resolve", lambda *a, **k: pytest.fail("looked up a name"))
    for call in (lambda: w4f.fingerprint_host(HOST, headers=bad),
                 lambda: scanner.probe_one(HOST, "/", 1.0, True, headers=bad)):
        with pytest.raises(ValueError) as e:
            call()
        assert "hunter2" not in str(e.value)
    assert net.sent == []


def test_python_api(net):
    for headers in ({"X-Tester": "someone"}, [("X-Tester", "someone")]):
        r = w4f.fingerprint_host(HOST, headers=headers)
        assert r["request_headers"] == ["X-Tester"] and "someone" not in repr(r)
        assert "X-Tester: someone\r\n" in net.request()
    for nothing in (None, {}, []):
        assert "request_headers" not in w4f.fingerprint_host(HOST, headers=nothing)


def test_repr_shows_names_only():
    assert repr(rh("X-Tester: hunter2")) == "RequestHeaders(X-Tester)"


# --- redirects ----------------------------------------------------------------

@pytest.mark.parametrize("scanned, host, allowed", [
    ("example.com", "example.com", True), ("example.com", "EXAMPLE.com.", True),
    ("example.com", "www.example.com", True), ("www.example.com", "example.com", True),
    ("www.abc.de", "abc.de", True), ("example.com", "a.b.example.com", True),
    ("www.example.com", "x.www.example.com", True), ("re.example.kr", "x.re.example.kr", True),
    ("b\u00fccher.example", "xn--bcher-kva.example", True),
    ("b\u00fccher.example", "www.xn--bcher-kva.example", True),
    # names beside the scanned one may be anybody's
    ("www.example.com", "api.example.com", False), ("shop.br.com", "evil.br.com", False),
    ("a.example.co.uk", "b.example.co.uk", False), ("a.re.kr", "b.re.kr", False),
    ("a.example.com", "example.com", False), ("a.example.com", "www.example.com", False),
    ("example.com", "example.net", False), ("example.com", "notexample.com", False),
    ("example.com", "example.com.evil.net", False), ("a.co.uk", "b.co.uk", False),
    # below a shared suffix are its customers
    ("github.io", "a.github.io", False), ("github.io", "www.github.io", False),
    ("www.github.io", "github.io", False), ("co.uk", "a.co.uk", False),
    ("gov.br", "www.gov.br", False), ("com", "a.com", False), ("dev", "a.dev", False), ("bank.in", "a.bank.in", False),
    ("a.github.io", "x.a.github.io", True), ("a.github.io", "b.github.io", False),
    ("203.0.113.1", "203.0.113.1", True), ("203.0.113.1", "203.0.113.2", False),
    ("203.0.113.1", "x.203.0.113.1", False), ("2001:db8::1", "[2001:db8:0::1]", True),
    ("2001:db8::1", "2001:db8::2", False), ("example.com", "203.0.113.1", False)])
def test_who_may_receive_the_headers(scanned, host, allowed):
    assert RH.may_receive(scanned, host) is allowed


def redirect(to):
    return f"HTTP/1.1 302 Found\r\nLocation: {to}\r\n\r\n".encode()


def test_every_hop_is_judged_against_the_scanned_host(net):
    net.replies.update({
        "example.com": redirect("https://www.example.com/"),
        "www.example.com": redirect("https://login.example.net/"),
        "login.example.net": redirect("https://cdn.login.example.net/"),
        "cdn.login.example.net": redirect("https://api.example.com/done")})
    out = scanner.http_get("example.com", 443, "/", 1.0,
                           headers=rh("X-Tester: someone", "User-Agent: scan/1"))
    got = {h: (b"X-Tester" in d, b"User-Agent: scan/1" in d) for h, d in net.sent}
    assert got == {"example.com": (True, True), "www.example.com": (True, True),
                   "login.example.net": (False, False), "cdn.login.example.net": (False, False),
                   "api.example.com": (True, True)}
    assert f"User-Agent: {UA}\r\n" in net.request(2)
    assert out["final_host"] == "api.example.com"


def test_a_redirected_host_needs_a_verified_certificate(net):
    """The retry without verification goes to whoever answered, not to www."""
    net.untrusted = {"example.com", "www.example.com"}
    net.replies["example.com"] = redirect("https://www.example.com/")
    scanner.http_get("example.com", 443, "/", 1.0,
                     headers=rh("X-Tester: someone", "User-Agent: scan/1"))
    first, second = net.sent
    assert first[0] == "example.com" and b"X-Tester" in first[1]
    assert second[0] == "www.example.com" and b"X-Tester" not in second[1]
    assert f"User-Agent: {UA}\r\n".encode() in second[1]


@pytest.mark.parametrize("to", [
    "https://evil.example.net/?t={q}", "https://{raw}.example.net/", "https://evil.example.net/{b}",
    "https://someone-9f8e7d@evil.example.net/", "https://www.example.com/?t={raw}",
    "https://{raw}.example.com/"])
def test_a_location_with_the_value_is_followed_only_on_the_scanned_host(net, to):
    raw = "someone-9f8e7d"
    to = to.format(raw=raw, q=quote(raw), b=base64.b64encode(raw.encode()).decode())
    net.replies["example.com"] = redirect(to)
    out = scanner.http_get("example.com", 443, "/", 1.0, headers=rh(f"X-Tester: {raw}"))
    assert [h for h, _ in net.sent] == ["example.com"] and net.lookups == []
    assert out["status"] == "HTTP/1.1 302 Found" and out["final_host"] == "example.com"
    assert out["redirects"] == [to]


def test_a_relative_location_with_the_value_stops_on_another_host(net):
    net.replies.update({"example.com": redirect("https://www.example.com/"),
                        "www.example.com": redirect("/?t=someone-9f8e7d")})
    scanner.http_get("example.com", 443, "/", 1.0, headers=rh("X-Tester: someone-9f8e7d"))
    assert len(net.sent) == 2


@pytest.mark.parametrize("to", ["/?u=someone-9f8e7d", "https://EXAMPLE.com/?u=someone-9f8e7d"])
def test_a_location_with_the_value_on_the_scanned_host_is_followed_as_sent(net, to):
    replies = [redirect(to), b"HTTP/1.1 200 OK\r\n\r\n"]
    net.replies["example.com"] = net.replies["EXAMPLE.com"] = lambda data: replies.pop(0)
    scanner.http_get("example.com", 443, "/", 1.0, headers=rh("X-Tester: someone-9f8e7d"))
    assert net.sent[1][1].startswith(b"GET /?u=someone-9f8e7d ")


def test_an_off_limits_redirect_without_the_value_is_still_followed(net):
    net.replies["example.com"] = redirect("https://www.example.net/")
    scanner.http_get("example.com", 443, "/", 1.0, headers=rh("X-Tester: someone"))
    assert [h for h, _ in net.sent] == ["example.com", "www.example.net"]


def test_a_value_naming_the_target_does_not_fake_a_redirect(net):
    r = scanner.probe_one(HOST, "/", 1.0, True, headers={"X-Target": HOST})
    assert "evidence_split" not in r and r["tls"]["http"]["final_host"] == HOST


# --- what is hidden -----------------------------------------------------------

def forms(s):
    b64 = base64.b64encode(s.encode()).decode()
    return {
        "raw": s, "lower": s.lower(), "upper": s.upper(),
        "percent": quote(s, safe=""), "percent-lower": quote(s, safe="").lower(),
        "percent-slash": quote(s), "percent-twice": quote(quote(s, safe=""), safe=""),
        "component": quote(s, safe="!'()*~"), "uri": quote(s, safe=";,/?:@&=+$#!'()*~"),
        "plus": quote(s, safe="").replace("%20", "+"),
        "html": html.escape(s), "html-dec": html.escape(s).replace("&#x27;", "&#39;"),
        "json": json.dumps(s)[1:-1], "json-slash": json.dumps(s)[1:-1].replace("/", "\\/"),
        "json-hex": json.dumps(s)[1:-1].replace("<", "\\u003c").replace(">", "\\u003E")
                        .replace("&", "\\u0026").replace("'", "\\u0027"),
        "base64": b64, "base64-url": b64.replace("+", "-").replace("/", "_"),
        "base64-percent": quote(b64, safe=""),
    }


@pytest.mark.parametrize("secret", [SECRET, "someone~~~???>>>", "a'b(c)/!*;d"])
@pytest.mark.parametrize("form", forms("x"))
def test_each_form_of_the_whole_value(form, secret):
    left = rh(f"User-Agent: {secret}").clean(f"<a>{forms(secret)[form]}</a>")
    assert re.fullmatch(r"<a>\[redacted\](=|%3D)*</a>", left)


@pytest.mark.parametrize("value, text, left", [
    ("Token token=abc", "t abc;", "t [redacted];"),
    ('Token token="abc", nonce="x/y z"', "abc x/y+z %22", "[redacted] [redacted] %22"),
    ("Token a=xyz, tail", "<Token a=xyz, tail> xyz", "<[redacted]> [redacted]"),
    ("Bearer x1y2", "got x1y2", "got [redacted]"),
    ("Bearer x1y2", "Bearer of news", "Bearer of news"),
    ("one  two", "one two one+%20two one\t two", "[redacted] [redacted] [redacted]"),
    ("one two", "one   two one&nbsp;two", "[redacted] [redacted]"),
    ("a+b c", "a+b c a%2Bb%20c", "[redacted] [redacted]"),
    ("abc", "xABCx", "x[redacted]x"), ("ab", "ab", "ab"),             # documented
    ("Basic " + base64.b64encode(b"user1:p4ss").decode(), "user1:p4ss p4ss user1",
     "[redacted] [redacted] user1"),
    ("Basic !!!not-base64", "!!!not-base64", "[redacted]"),
    ("aab", "aaab aabaab", "a[redacted] [redacted][redacted]")])
def test_credentials_within_a_value(value, text, left):
    assert rh(f"Authorization: {value}").clean(text) == left


def test_the_words_of_a_user_agent_stay_visible():
    h = rh("User-Agent: Security scanner key=nginx")
    assert h.clean("Security by nginx, scanner") == "Security by nginx, scanner"
    assert h.clean("for security scanner key=nginx") == "for [redacted]"


@pytest.mark.parametrize("status, want", [
    ("HTTP/1.1 403 Forbidden", "HTTP/1.1 403 [redacted]"), ("HTTP/2 403", "HTTP/2 403"),
    ("HTTP/Forbidden 403 OK", "HTTP/[redacted] 403 OK"), ("ERROR: Forbidden", "ERROR: [redacted]")])
def test_only_a_real_protocol_and_code_are_kept(status, want):
    assert rh("X-T: Forbidden").clean(status, "status") == want
    assert rh("X-T: error").clean("ERROR: an error", "status") == "ERROR: an [redacted]"
    assert rh("X-T: HTTP/1.1 403").clean("HTTP/1.1 403 no", "status") == "HTTP/1.1 403 no"


def test_the_stored_status_keeps_its_code(net):
    net.replies[HOST] = b"HTTP/1.1 403 no\r\n\r\n"
    r = scanner.probe_one(HOST, "/", 1.0, True, headers={"X-T": "HTTP/1.1 403"})
    assert r["tls"]["http"]["status"] == "HTTP/1.1 403 no"


def test_secret_in_the_protocol_field():
    assert "s3cret" not in rh("X-T: s3cretvalue99").clean("HTTP/s3cretvalue99 200 OK", "status")


def test_clean_keeps_shape_types_and_our_own_keys():
    h = rh("X-T: status")
    assert h.clean({"status": "HTTP/1.1 200 status", "n": 7, "ok": True, "none": None,
                    "headers": {"x-status": "a\0status"}, "l": ["status", "b"]}) == {
        "status": "HTTP/1.1 200 [redacted]", "n": 7, "ok": True, "none": None,
        "headers": {"x-[redacted]": "a[redacted]"}, "l": ["[redacted]", "b"]}


def test_a_full_set_of_headers_against_hostile_responses():
    import time
    params = ",".join(f"k{i}=ab/{i:04}" for i in range(80))
    h = rh(*(f"X-{i}: Tok a{i}=1,{params}" for i in range(16)))
    value = f"Tok a1=1,{params}"
    for response in ({"headers": {f"{i:x}": "abcd" for i in range(5000)}},
                     {"title": (value[:-1] + "!") * 64}, {"title": "k1=" * 21845},
                     {"title": ("a" + " " * 40) * 1600}):
        started = time.monotonic()
        h.clean(response)
        assert time.monotonic() - started < 1        # about 0.1 s here


# --- the flag changes no verdict ----------------------------------------------

CORPUS = pathlib.Path(__file__).parent / "fixtures"
CASES = [json.loads(x) for x in (CORPUS / "benchmark" / "corpus.jsonl").read_text().splitlines()
         if x.strip()] + [json.loads(p.read_text()) for p in sorted(
             (CORPUS / "attribution").glob("*.json"))]
COLLIDING = ["Security", "cloudflare", "nginx", "Attention Required!", "server: cloudflare",
             "Basic bmdpbng6Y2xvdWRmbGFyZQ==", "Token a=cf-ray, b=AkamaiGHost", "blocked"]


def raw(http):
    lines = [http.get("status") or "HTTP/1.1 200 OK"]
    lines += [f"{k}: {v}" for k, v in (http.get("headers") or {}).items()]
    lines += [f"Set-Cookie: {c}" for c in http.get("set-cookie-list") or []]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")


def judged(r):
    """Everything in a result that says what was found, without quoted text."""
    att, e = r["attribution"], r["exposure"]
    return {
        "verdict": [{k: m.get(k) for k in ("vendor", "signals", "confidence", "categories",
                                           "deployment", "ranges_contradict")}
                    for m in r["verdict"]],
        "attribution": {k: att.get(k) for k in ("state", "vendor", "score", "basis", "role")},
        "related": [[c["vendor"] for c in att.get(k) or []]
                    for k in ("alternatives", "layers", "related", "candidates")],
        "exposure": {k: e.get(k) for k in ("exposure", "edge", "confirmed_by", "passive_exposure")},
        "block": {k: (r.get("block") or {}).get(k) for k in ("vendor", "source", "confidence")},
        "other": [bool(r.get("interception")), r.get("error_class"), bool(r.get("evidence_split")),
                  (r.get("ws") or {}).get("upgrade_supported"),
                  (r.get("grpc") or {}).get("grpc_supported")],
        "origins": [(c["state"], c.get("refusal_basis"), c.get("content"))
                    for c in e.get("origin_checks") or []],
    }


@pytest.mark.parametrize("value", COLLIDING)
@pytest.mark.parametrize("name", ["User-Agent", "X-Tester"])
def test_signature_corpus_reads_the_same_with_the_flag(net, monkeypatch, name, value):
    for case in CASES:
        seen = case["observations"]
        http = (seen.get("tls") or {}).get("http") or seen.get("http") or {}
        net.replies[HOST] = raw(http)
        monkeypatch.setattr(scanner, "resolve", lambda h, **k: {
            key: list(seen.get(key) or []) for key in ("ips", "ptr", "cname")} | {"ptr_by_ip": {}})
        plain, flagged = (scanner.probe_one(HOST, "/", 1.0, True, **extra)
                          for extra in ({}, {"headers": {name: value}}))
        assert judged(plain) == judged(flagged)
        assert [list((r["tls"] or {}).get("http") or ()) for r in (plain, flagged)] == [
            list((plain["tls"] or {}).get("http") or ())] * 2


def test_evidence_is_filtered_before_it_is_cut():
    """A value that crosses the 60th character would otherwise leave its start."""
    pad = "x" * 48
    seen = {"tls": {"http": {"status": "HTTP/1.1 200 OK", "set-cookie-list": [f"__cf_bm={pad}{SECRET}"],
                             "headers": {"cf-ray": f"{pad}{SECRET}", "x-tyk-" + SECRET.lower(): "1",
                                         "x-tyk-id": f"{pad}{SECRET}"}}}}
    shown = json.dumps(scanner.fingerprint(seen, rh(f"X-T: {SECRET}").clean))
    assert "tester-9" not in shown.lower() and shown.count(pad) >= 6 and "x-tyk-[redacted]" in shown
    assert "Tester-9" in json.dumps(scanner.fingerprint(seen))


PAGES = [
    ("403 Forbidden", "", "Attention Required! | Cloudflare", "cloudflare security"),
    ("403 Forbidden", "Server: cloudflare\r\nCF-Ray: a\r\n", "Just a moment", "nginx"),
    ("403 Forbidden", "", "Request Rejected", "The requested URL was rejected. Please consult "
     "with your administrator. Your support ID is: 1"),
    ("403 Forbidden", "", "The URL you requested has been blocked", "fortinet security"),
    ("403 Forbidden", "Server: AkamaiGHost\r\n", "Access Denied", "Reference #18. errors.edgesuite.net"),
    ("403 Forbidden", "", "Sucuri WebSite Firewall - Access Denied", "sucuri cloudproxy"),
    ("403 Forbidden", "", "x", "generated by wordfence blocked"),
    ("403 Forbidden", "", "ERROR: The request could not be satisfied", "Request blocked. cloudfront"),
    ("403 Forbidden", "", "Invalid Connection", "fortinet"),
    ("200 OK", "Server: nginx\r\n", "Security", "cloudflare"),
]


@pytest.mark.parametrize("value", COLLIDING)
@pytest.mark.parametrize("name", ["User-Agent", "X-Tester"])
def test_block_pages_and_origins_read_the_same_with_the_flag(net, tmp_path, capsys, name, value):
    found = set()
    for status, headers, title, body in PAGES:
        page = f"<title>{title}</title>{body} {'word ' * 300}".encode()
        net.replies = dict.fromkeys((HOST, EDGE, ORIGIN), (
            f"HTTP/1.1 {status}\r\n{headers}grpc-status: 7\r\n"
            f"Content-Length: {len(page)}\r\n\r\n").encode() + page)
        results = []
        for extra in ([], ["--header", f"{name}: {value}"], ["--verify"],
                      ["--verify", "--header", f"{name}: {value}"]):
            cli.main(["--target", HOST, "--ws", "/", "--grpc", "--check-origin",
                      "--known-origin", f"{HOST}={ORIGIN}", "--quiet",
                      "--json", str(tmp_path / "o"), *extra])
            results.append(judged(json.loads((tmp_path / "o").read_text())[0]))
        assert results[0] == results[1] and results[2] == results[3]
        found.add(results[2]["block"]["vendor"])
    assert len(found) > 5                            # the pages really are block pages


def test_the_reported_case(net, monkeypatch):
    """A User-Agent with "Security" in it used to hide the block page."""
    from test_block_page import _fortiweb_body_en
    page = _fortiweb_body_en(" Web Security block: the URL you requested has been blocked ")
    page = page if isinstance(page, bytes) else page.encode()
    net.replies[HOST] = b"HTTP/1.1 403 Forbidden\r\n\r\n" + page
    plain = scanner.probe_one(HOST, "/", 1.0, True)
    flagged = scanner.probe_one(HOST, "/", 1.0, True,
                                headers={"User-Agent": "Example Security blocked requested"})
    assert judged(plain) == judged(flagged)


# --- nothing leaks, end to end ------------------------------------------------

def echoing(status="200 OK", cookie=True):
    """A server that repeats the secret in every form, everywhere."""
    f = forms(SECRET)

    def reply(data):
        lines = [f"HTTP/1.1 {status} {SECRET}", f"CF-Ray: {f['raw']}", "Server: cloudflare " + f["percent"],
                 f"Via: {'y' * 45} {f['raw']}", f"grpc-message: {f['percent']}", "grpc-status: 7",
                 f"sec-websocket-accept: {f['base64']}"]
        lines += [f"X-Cache: {v}" for v in f.values()]
        lines.append(f"Location: https://evil.example.net/?q={f['percent']}")
        if cookie:
            lines += [f"Set-Cookie: __cf_bm={v}" for v in f.values()]
        body = f"<title>Attention Required! {' '.join(f.values())}</title>cloudflare"
        return ("\r\n".join(lines) + f"\r\nContent-Length: {len(body)}\r\n\r\n{body}").encode()
    return reply


def pieces():
    """Every 8-character stretch of the secret and of its encodings."""
    return {f[i:i + 8].lower() for f in forms(SECRET).values() for i in range(len(f) - 7)}


@pytest.fixture
def everything(net, tmp_path, capsys, caplog):
    """Run the CLI with every option that sends or shows something."""
    def run(*argv, hosts=(HOST,), header=f"X-Tester: {SECRET}"):
        caplog.set_level(logging.DEBUG)
        args = [x for h in hosts for x in ("--target", h)]
        args += [x for f in FORMATS for x in (f"--{f}", str(tmp_path / f"o.{f}"))]
        code = cli.main([*args, "--header", header, *argv])
        out = capsys.readouterr()
        texts = {f: (tmp_path / f"o.{f}").read_text() for f in FORMATS}
        return code, {**texts, "stdout": out.out, "stderr": out.err, "log": caplog.text}
    return run


def assert_clean(texts):
    for where, text in texts.items():
        low = text.lower()
        leaked = [p for p in pieces() if p in low]
        assert not leaked, (where, leaked[:3])


@pytest.mark.parametrize("status", ["200 OK", "403 Forbidden", "302 Found"])
@pytest.mark.parametrize("verbose", [[], ["-v"]])
def test_no_output_contains_the_value(net, everything, tmp_path, status, verbose):
    net.replies = dict.fromkeys((HOST, EDGE, ORIGIN), echoing(status))
    (tmp_path / "base.json").write_text(json.dumps([{
        "hostport": f"{HOST}:443", "exposure": {"exposure": "PROTECTED"},
        "attribution": {"state": "ATTRIBUTED", "vendor": "fastly"}}]))
    code, texts = everything("--verify", "--ws", "/", "--grpc", "--check-origin", "--known-origin",
                             f"{HOST}={ORIGIN}", "--baseline", str(tmp_path / "base.json"), *verbose)
    assert_clean(texts)
    r = json.loads(texts["json"])[0]
    assert r["request_headers"] == ["X-Tester"]
    assert r["tls"]["http"]["status"].startswith(f"HTTP/1.1 {status[:3]} ")
    assert r["grpc"]["grpc_status"] == "7" and r["ws"]["status"]
    assert r["attribution"]["vendor"] == "cloudflare"        # evidence survives
    check, = [c for c in r["exposure"]["origin_checks"] if c["address"] == ORIGIN]
    assert check["state"] == "edge"
    for where in ("json", "stdout") if verbose else ("json",):
        assert RH.REDACTED in texts[where]                   # it was echoed and caught
    assert "changes since baseline" in texts["stdout"]
    assert {h for h, _ in net.sent} == {HOST, EDGE, ORIGIN}   # not the redirect's target
    assert all(SECRET.encode() in data for _, data in net.sent)


def test_origin_check_sends_the_header_and_hides_it_in_the_evidence(net, everything):
    net.replies.update({EDGE: echoing(), ORIGIN: echoing("403 Forbidden")})
    _, texts = everything("--check-origin", "--known-origin", f"{HOST}={ORIGIN}", "-v")
    assert_clean(texts)
    exposure = json.loads(texts["json"])[0]["exposure"]
    check = exposure["origin_checks"][0]
    assert check["state"] == "edge" and RH.REDACTED in check["evidence"][0]
    assert RH.REDACTED in exposure["origin_reference"]["status"]
    for address in (EDGE, ORIGIN):
        data = next(d for h, d in net.sent if h == address)
        assert f"X-Tester: {SECRET}\r\n".encode() in data


def test_errored_hosts_do_not_leak(net, everything):
    word = "someone-9f8e7d6c"

    def reply(data):
        raise OSError(f"broken by {word}")
    net.replies[HOST] = reply
    code, texts = everything("--ws", "/", "--grpc", "-v", header=f"X-Tester: {word}")
    assert code == 1 and "ERROR: broken by [redacted]" in texts["json"]
    assert not any(word[:8] in t.lower() for t in texts.values())


def test_probe_errors_are_redacted(net):
    h = rh("X-T: someone-9f8e7d6c")
    net.replies[HOST] = OSError("broken by someone-9f8e7d6c")
    r = scanner.probe_one(HOST, "/", 1.0, False, ws_path="/", grpc=True, headers=h)
    assert r["ws"]["error"].endswith("broken by [redacted]")
    assert r["grpc"]["error"].endswith("broken by [redacted]")


@pytest.mark.parametrize("broken", ["fingerprint", "match_block_page", "detect_interception",
                                    "attribute", "_exposure_assess", "ws_probe"])
def test_an_exception_at_any_point_leaves_nothing_behind(net, monkeypatch, broken):
    def boom(*a, **k):
        raise RuntimeError(f"cannot handle {SECRET}")
    net.replies[HOST] = echoing("403 Forbidden")
    monkeypatch.setattr(scanner, broken, boom)
    r = scanner.probe_one(HOST, "/", 1.0, True, verify=True, ws_path="/", grpc=True,
                          headers={"X-T": SECRET})
    assert_clean({"result": json.dumps(r, default=str)})


@pytest.mark.parametrize("do_http, options, recorded", [
    (True, {}, True), (False, {}, False), (False, {"verify": True}, True),
    (False, {"ws_path": "/"}, True), (False, {"grpc": True}, True)])
def test_names_are_recorded_only_when_a_request_was_made(net, do_http, options, recorded):
    r = scanner.probe_one(HOST, "/", 1.0, do_http, headers={"X-T": "abcd"}, **options)
    assert r.get("request_headers") == (["X-T"] if recorded else None)
    assert bool(net.sent) is recorded


def test_names_are_not_recorded_when_nothing_was_reached(net, monkeypatch):
    net.replies[HOST] = ConnectionRefusedError("refused")
    assert "request_headers" not in scanner.probe_one(HOST, "/", 1.0, True, headers={"X-T": "abcd"})
    monkeypatch.setattr(scanner, "resolve", lambda h, **k: {"ips": [], "dns_error": "dns-nxdomain"})
    assert "request_headers" not in scanner.probe_one(HOST, "/", 1.0, True, verify=True,
                                                      headers={"X-T": "abcd"})


def test_without_the_flag_nothing_is_recorded(net, tmp_path, capsys):
    assert cli.main(["--target", HOST, "--json", str(tmp_path / "o")]) == 0
    assert "request_headers" not in (tmp_path / "o").read_text()


def test_help_says_what_it_is_for():
    text = " ".join(cli.build_parser().format_help().split())
    assert "to identify yourself when a testing programme asks for it" in text
    assert not re.search(r"bypass|evade|get past", text[text.index("--header '"):][:900], re.I)


# --- ordinary words as values -------------------------------------------------

def test_a_value_within_the_scanned_name_stops_no_redirect(net):
    net.replies["example.com"] = redirect("https://www.example.com/")
    out = scanner.http_get("example.com", 443, "/", 1.0, headers=rh("X-Bug-Bounty: Example"))
    assert out["final_host"] == "www.example.com" and "redirect_stopped" not in out


@pytest.mark.parametrize("to", ["https://www.example.net/?c=true", "https://example.net/true"])
def test_a_stopped_redirect_is_reported(net, to):
    net.replies["example.com"] = redirect(to)
    r = scanner.probe_one("example.com", "/", 1.0, True, headers={"X-Bug-Bounty": "true"})
    assert r["tls"]["http"]["final_host"] == "example.com"
    assert "--header" in r["tls"]["http"]["redirect_stopped"]
    assert "REDIRECT-STOPPED" in report.fmt_summary_table([r])
    assert "--header" in report.fmt_block(r)
    assert "Redirect not followed" in report.md_doc([r])
    assert "REDIRECT-STOPPED" in report.html_doc([r])


def test_the_stop_message_is_not_redacted(net):
    net.replies["example.com"] = redirect("https://www.example.net/?a=header")
    r = scanner.probe_one("example.com", "/", 1.0, True, headers={"X-Tester": "header"})
    assert r["tls"]["http"]["redirect_stopped"] == "its address contains a --header value"


@pytest.mark.parametrize("value", [
    "jane:abcdef123456", "id=jane;key=abcdef123456", 'key="abcdef123456"',
    "Bearer abcdef123456", "Token token=abcdef123456"])
def test_part_of_a_value_reaches_no_other_organisation(net, value):
    net.replies["example.com"] = redirect("https://www.example.net/?k=abcdef123456")
    out = scanner.http_get("example.com", 443, "/", 1.0, headers=rh(f"X-Auth: {value}"))
    assert [h for h, _ in net.sent] == ["example.com"]
    assert "abcdef123456" not in str(rh(f"X-Auth: {value}").clean(out["redirects"]))


@pytest.mark.parametrize("args", [
    ["--json", "C:\\out.json", "--bogus"], ["--target", "a.com:443/p", "--bogus"]])
def test_ordinary_arguments_do_not_look_like_headers(args, capsys):
    with pytest.raises(SystemExit):
        cli.main(args)
    assert "--bogus" in capsys.readouterr().err
