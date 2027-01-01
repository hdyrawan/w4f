"""Direct origin fetch and the egress control, over real loopback sockets.

Certificates come from the ``openssl`` binary at run time, so these also run
without `cryptography`. "ACn" and "An" are the acceptance cases and review
amendments of the origin check.
"""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

from w4f import origincheck as OC
from w4f import scanner

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="needs the openssl binary")

HOST = "www.example.com"
PAGE = " ".join(f"word{i}" for i in range(400)).encode()
NGINX_400 = (b"<html><head><title>400 No required SSL certificate was sent</title></head>"
             b"<body><center>No required SSL certificate was sent</center></body></html>")

_CNF = """
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
[leaf]
subjectAltName = DNS:www.example.com
certificatePolicies = 2.23.140.1.2.1
"""


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    """ca.pem; leaf.* issued by it with the marks of a public CA; self.* self-signed."""
    d = tmp_path_factory.mktemp("pki")
    (d / "c.cnf").write_text(_CNF)

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

    new = ("req", "-config", "c.cnf", "-newkey", "rsa:2048", "-nodes")
    openssl(*new, "-x509", "-days", "30", "-extensions", "ca", "-keyout", "ca.key",
            "-out", "ca.pem", "-subj", "/O=Actalis/CN=Loopback Test CA")
    openssl(*new, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", f"/CN={HOST}")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "7", "-days", "30", "-extfile", "c.cnf", "-extensions", "leaf",
            "-out", "leaf.pem")
    openssl(*new, "-x509", "-days", "30", "-extensions", "leaf", "-keyout", "self.key",
            "-out", "self.pem", "-subj", f"/CN={HOST}")
    return d


@pytest.fixture(autouse=True)
def no_packets_off_loopback(monkeypatch):
    monkeypatch.setattr(scanner, "EGRESS_CONTROL_ADDRESS", "127.0.0.1")
    monkeypatch.setattr(scanner, "EGRESS_CONTROL_ADDRESS_V6", "::1", raising=False)
    real = scanner._connect

    def guarded(address, *a, **kw):
        assert address[0].startswith(("127.", "::1")), f"test tried to reach {address}"
        return real(address, *a, **kw)
    monkeypatch.setattr(scanner, "_connect", guarded)


def http(body=b"", status="200 OK", *headers, length=True):
    lines = [f"HTTP/1.1 {status}", *headers]
    if length:
        lines.append(f"Content-Length: {len(body)}")
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


class Server:
    """TLS on loopback. ``reply`` is bytes, or a callable given the TLS socket."""

    def __init__(self, pki, reply=b"", cert="self", tweak=None):
        self.reply, self.connections, self.requests = reply, 0, []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(pki / f"{cert}.pem", pki / f"{cert}.key")
        if tweak:
            tweak(self.ctx)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        conn.settimeout(10)
        try:
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                self.requests.append(data)
                if callable(self.reply):
                    self.reply(tls)
                else:
                    tls.sendall(self.reply)
                    tls.unwrap()
        except OSError:
            pass
        finally:
            conn.close()


@pytest.fixture
def serve(pki):
    servers = []

    def make(*a, **kw):
        servers.append(Server(pki, *a, **kw))
        return servers[-1]
    yield make
    for s in servers:
        s.sock.close()


@pytest.fixture
def trusted(pki, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(pki / "ca.pem"))


def closed_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def fetch(port, **kw):
    kw = {"timeout": 5.0, "allow_internal": True, **kw}
    return scanner.fetch_at(HOST, 443, "127.0.0.1", port, **kw)


def require_client_cert(pki):
    def tweak(ctx):
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(pki / "ca.pem")
    return tweak


# --- the request and the response ---------------------------------------------

def test_one_get_with_the_targets_sni_and_host(serve, trusted):
    names = []
    srv = serve(http(PAGE, "200 OK", "Set-Cookie: a=1", "Set-Cookie: b=2"), cert="leaf",
                tweak=lambda c: setattr(c, "sni_callback", lambda s, n, x: names.append(n)))
    out = scanner.fetch_at(HOST, 8443, "127.0.0.1", srv.port, "/p?q=1", 5.0,
                           allow_internal=True)
    assert out["phase"] == "done" and out["error_kind"] is None
    assert out["status_code"] == 200 and out["body"] == PAGE and out["body_complete"]
    assert out["set-cookie-list"] == ["a=1", "b=2"]
    assert out["chain_verified"] is True and len(out["leaf_sha256"]) == 64
    assert names == [HOST]
    assert srv.connections == 1 and len(srv.requests) == 1
    assert srv.requests[0].startswith(b"GET /p?q=1 HTTP/1.1\r\n")
    assert b"\r\nHost: www.example.com:8443\r\n" in srv.requests[0]


@pytest.mark.parametrize("target, wire", [
    ("www.example.com.", b"www.example.com"),
    ("b\u00fccher.example.com", b"xn--bcher-kva.example.com")])
def test_sni_and_host_carry_the_same_wire_name(serve, target, wire):
    """A strict server rejects "www.example.com." and would read as a lock."""
    names = []
    srv = serve(http(PAGE), tweak=lambda c: setattr(
        c, "sni_callback", lambda s, n, x: names.append(n)))
    out = scanner.fetch_at(target, 443, "127.0.0.1", srv.port, allow_internal=True)
    assert out["status_code"] == 200
    assert set(names) == {wire.decode()}
    assert b"\r\nHost: " + wire + b"\r\n" in srv.requests[0]


def test_unverified_certificate_costs_a_connection_but_only_one_get(serve):
    srv = serve(http(PAGE))
    out = fetch(srv.port)
    assert out["phase"] == "done" and out["chain_verified"] is False
    assert srv.connections == 2 and len(srv.requests) == 1


def test_only_a_verification_failure_triggers_the_second_handshake(serve):
    srv = serve(tweak=lambda c: setattr(
        c, "sni_callback", lambda *a: ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE))
    out = fetch(srv.port)
    assert (out["phase"], out["error_kind"]) == ("tls", "tls-failure")
    assert srv.connections == 1


def test_a_failed_second_dial_is_not_a_closed_port(serve, monkeypatch):
    """The address completed TCP once, so "refused" now would be a false lock."""
    srv = serve(http(PAGE))
    real, calls = scanner._connect, []

    def flaky(*a, **kw):
        calls.append(a)
        if len(calls) > 1:
            raise ConnectionRefusedError(111, "Connection refused")
        return real(*a, **kw)
    monkeypatch.setattr(scanner, "_connect", flaky)
    out = fetch(srv.port)
    assert (out["phase"], out["error_kind"]) == ("tls", "reconnect-failed")


def test_ac5_closed_port_is_refused_without_a_retry(monkeypatch):
    real, calls = scanner._connect, []
    monkeypatch.setattr(scanner, "_connect",
                        lambda *a, **kw: calls.append(a) or real(*a, **kw))
    out = fetch(closed_port())
    assert (out["phase"], out["error_kind"]) == ("connect", "refused")
    assert len(calls) == 1


def test_tcp_timeout_is_retried_once_inside_the_deadline(monkeypatch):
    budgets = []

    def timing_out(address, timeout, public_only=False):
        budgets.append(timeout)
        time.sleep(timeout)
        raise socket.timeout("timed out")
    monkeypatch.setattr(scanner, "_connect", timing_out)
    started = time.monotonic()
    out = fetch(443, timeout=0.6)
    assert (out["phase"], out["error_kind"]) == ("connect", "timeout")
    assert len(budgets) == 2 and time.monotonic() - started < 1.0


def test_ac9_network_unreachable_has_its_own_kind(monkeypatch):
    def unreachable(*a, **kw):
        raise OSError(101, "Network is unreachable")
    monkeypatch.setattr(scanner, "_connect", unreachable)
    assert fetch(443)["error_kind"] == "network-unreachable"


@pytest.mark.parametrize("addr", ["169.254.169.254", "10.0.0.1", "127.0.0.1", "::1",
                                  "::ffff:10.0.0.1"])
def test_ac19_internal_address_opens_no_socket(addr, monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("socket opened")
    monkeypatch.setattr(scanner, "_connect", boom)
    monkeypatch.setattr(scanner.socket, "socket", boom)
    out = scanner.fetch_at(HOST, 443, addr, 443, "/", 1.0)
    assert (out["phase"], out["error_kind"]) == ("connect", "internal-refused")


def test_a_name_is_never_resolved(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("resolved a name")
    monkeypatch.setattr(scanner.socket, "getaddrinfo", boom)
    assert scanner.fetch_at(HOST, 443, "origin.example.com", 443)["error_kind"] == "bad-address"


def test_ac20_redirect_is_returned_not_followed(serve):
    inner = serve(http(PAGE))
    srv = serve(http(b"", "302 Found", f"Location: https://127.0.0.1:{inner.port}/meta"))
    out = fetch(srv.port)
    assert out["status_code"] == 302 and out["headers"]["location"].endswith("/meta")
    assert len(srv.requests) == 1 and inner.connections == 0


def test_remote_text_is_sanitised(serve):
    srv = serve(http(b"<title>a\x1b[31mb</title>", "200 O\x1bK", "Server: x\x1b[2Jy\x07"))
    out = fetch(srv.port)
    text = repr({k: v for k, v in out.items() if k != "body"})
    assert "\\x1b" not in text and "\\x07" not in text
    assert out["title"] == "a[31mb"


# --- refusals -----------------------------------------------------------------

def test_ac4_tls13_client_certificate_alert(serve, pki):
    srv = serve(http(PAGE), tweak=require_client_cert(pki))
    out = fetch(srv.port)
    assert (out["phase"], out["error_kind"]) == ("request", "client-cert-required")
    assert out["bytes_received"] == 0 and srv.requests == []


def test_ac4_client_certificate_alert_is_read_after_a_failed_send(serve, pki, monkeypatch):
    srv = serve(http(PAGE), tweak=require_client_cert(pki))

    def broken(self, data, flags=0):
        raise BrokenPipeError(32, "Broken pipe")
    monkeypatch.setattr(ssl.SSLSocket, "sendall", broken)
    assert fetch(srv.port)["error_kind"] == "client-cert-required"


def test_tls12_client_certificate_demand_stays_generic(serve, pki):
    def tweak(ctx):
        require_client_cert(pki)(ctx)
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    out = fetch(serve(tweak=tweak).port)
    assert out["phase"] == "tls" and out["error_kind"] in ("tls-failure", "closed")


def test_a5_unrecognized_name_alert(serve):
    srv = serve(tweak=lambda c: setattr(
        c, "sni_callback", lambda *a: ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME))
    out = fetch(srv.port)
    assert (out["phase"], out["error_kind"]) == ("tls", "sni-rejected")


def test_a5_close_after_tls_with_no_bytes(serve):
    out = fetch(serve(lambda tls: None).port)
    assert (out["phase"], out["error_kind"]) == ("request", "closed")
    assert out["bytes_received"] == 0


def test_partial_head_then_close_is_told_apart_from_silence(serve):
    out = fetch(serve(lambda tls: tls.sendall(b"HTTP/1.1 200 OK\r\nServ")).port)
    assert (out["phase"], out["error_kind"]) == ("request", "closed")
    assert out["bytes_received"] > 0


def test_close_during_the_handshake_is_not_a_close_after_tls():
    with socket.create_server(("127.0.0.1", 0)) as s:
        def slam():
            for _ in range(2):
                try:
                    s.accept()[0].close()
                except OSError:
                    return
        threading.Thread(target=slam, daemon=True).start()
        out = fetch(s.getsockname()[1])
    assert (out["phase"], out["error_kind"]) == ("tls", "closed")


# --- body framing and hostile input -------------------------------------------

def chunked(*parts):
    return http(b"", "200 OK", "Transfer-Encoding: chunked", length=False) + b"".join(parts)


def test_chunked_body_is_decoded(serve):
    out = fetch(serve(chunked(b"5\r\nhello\r\n", b"6;ext=1\r\n world\r\n", b"0\r\n\r\n")).port)
    assert out["body"] == b"hello world" and out["body_complete"]


def test_interim_response_is_skipped(serve):
    out = fetch(serve(b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n" + http(b"hi")).port)
    assert out["status_code"] == 200 and out["body"] == b"hi" and "link" not in out["headers"]


@pytest.mark.parametrize("size, complete, capped", [
    (scanner.ORIGIN_BODY_MAX, True, False), (scanner.ORIGIN_BODY_MAX + 1, False, True)])
@pytest.mark.parametrize("framing", ["length", "chunked", "close"])
def test_body_cap(serve, size, complete, capped, framing):
    body = b"x" * size
    reply = {"length": http(body),
             "chunked": chunked(b"%x\r\n" % size, body, b"\r\n0\r\n\r\n"),
             "close": http(body, length=False)}[framing]
    out = fetch(serve(reply).port)
    assert len(out["body"]) == scanner.ORIGIN_BODY_MAX
    assert (out["body_complete"], out["body_capped"]) == (complete, capped)


@pytest.mark.parametrize("reply", [
    lambda tls: tls.sendall(http(PAGE, length=False)),              # no close_notify
    lambda tls: tls.sendall(http(PAGE).replace(b"Length: ", b"Length: 9")),
], ids=["ragged-close", "short-of-length"])
def test_body_cut_by_an_early_close_is_incomplete(serve, reply):
    out = fetch(serve(reply).port)
    assert out["phase"] == "done" and out["body"] == PAGE
    assert not out["body_complete"] and not out["body_capped"]


@pytest.mark.parametrize("reply", [
    chunked(b"zz\r\nhello"), chunked(b"-5\r\nhello"), chunked(b"\r\n"),
    chunked(b"f" * 5000), chunked(b"F" * 17 + b"\r\nhello"), chunked(b"2\r\nhello\r\n"),
    http(b"x", "200 OK", "Content-Length: -1", length=False),
    http(b"x", "200 OK", "Content-Length: 1", "Content-Length: 2", length=False),
])
def test_ac17_bad_framing_is_incomplete_not_an_exception(serve, reply):
    out = fetch(serve(reply).port)
    assert out["phase"] == "done" and out["status_code"] == 200
    assert out["body_error"] and not out["body_complete"]


def test_ac17_huge_chunk_size_is_bounded(serve):
    def reply(tls):
        tls.sendall(chunked(b"ffffffffffffffff\r\n"))
        while True:
            tls.sendall(b"x" * 16384)
    out = fetch(serve(reply).port)
    assert len(out["body"]) == scanner.ORIGIN_BODY_MAX and out["body_capped"]


@pytest.mark.parametrize("prefix, unit", [
    (http(b"", length=False), b"x" * 4096),                     # endless body
    (b"HTTP/1.1 200 OK\r\n", b"X-A: " + b"y" * 4000 + b"\r\n"),  # endless head
    (b"", b"HTTP/1.1 100 Continue\r\n\r\n"),                    # endless interim heads
    (http(b"", "200 OK", "Transfer-Encoding: chunked", length=False),
     b"1;" + b"e" * 1000 + b"\r\nx\r\n"),                       # mostly chunk extensions
])
def test_ac17_endless_streams_stop_at_a_byte_budget(serve, prefix, unit):
    def reply(tls):
        tls.sendall(prefix)
        while True:
            tls.sendall(unit)
    started = time.monotonic()
    out = fetch(serve(reply).port, timeout=20.0)
    assert time.monotonic() - started < 10
    assert out["bytes_received"] <= scanner._ORIGIN_RAW_MAX + 8192
    assert len(out["body"]) <= scanner.ORIGIN_BODY_MAX and not out["body_complete"]


@pytest.mark.parametrize("prefix, phase", [
    (b"", "request"), (b"HTTP/1.1 200 OK\r\nX: ", "request"),
    (http(b"", length=False), "done")], ids=["status", "header", "body"])
def test_ac17_slow_drip_cannot_restart_the_clock(serve, prefix, phase):
    def reply(tls):
        tls.sendall(prefix)
        while True:
            tls.sendall(b"H")
            time.sleep(0.05)
    started = time.monotonic()
    out = fetch(serve(reply).port, timeout=1.0)
    assert time.monotonic() - started < 2.0
    assert out["phase"] == phase
    assert (out["error_kind"] or out["body_error"]) in ("timeout", "malformed")
    assert not out["body_complete"]


def test_ac17_silent_handshake_is_bounded():
    with socket.create_server(("127.0.0.1", 0)) as s:
        started = time.monotonic()
        out = fetch(s.getsockname()[1], timeout=0.8)
        assert time.monotonic() - started < 1.8
    assert (out["phase"], out["error_kind"]) == ("tls", "timeout")


@pytest.mark.parametrize("reply", [
    http(PAGE, "200 OK", *(f"X-{i}: " + "y" * 1000 for i in range(80))),
    b"HTTP/1.1 103 Early Hints\r\n\r\n" * 10 + http(PAGE)], ids=["head", "interim"])
def test_ac17_oversized_heads_are_malformed(serve, reply):
    out = fetch(serve(reply).port)
    assert (out["phase"], out["error_kind"]) == ("request", "malformed")


def test_a_failed_send_followed_by_silence_is_a_closed_connection(serve, monkeypatch):
    srv = serve(lambda tls: None)

    def broken(self, data, flags=0):
        raise BrokenPipeError(32, "Broken pipe")
    monkeypatch.setattr(ssl.SSLSocket, "sendall", broken)
    out = fetch(srv.port, timeout=0.8)
    assert (out["phase"], out["error_kind"]) == ("request", "closed")


@pytest.mark.parametrize("allow", [True, False])
def test_every_dial_repeats_the_internal_address_guard(monkeypatch, allow):
    guards = []

    def dial(address, timeout, public_only=False):
        guards.append(public_only)
        raise socket.timeout("timed out")
    monkeypatch.setattr(scanner, "_connect", dial)
    monkeypatch.setattr(scanner, "_is_internal_literal", lambda h: False)
    scanner.fetch_at(HOST, 443, "127.0.0.1", 443, allow_internal=allow, timeout=1.0)
    assert guards == [not allow] * 2


def test_non_http_answer_is_malformed(serve):
    out = fetch(serve(b"SSH-2.0-x\r\n\r\n").port)
    assert (out["phase"], out["error_kind"]) == ("request", "malformed")


# --- egress control -----------------------------------------------------------

def test_ac15_egress_control_sends_a_handshake_and_no_get(serve):
    names = []
    srv = serve(http(PAGE), tweak=lambda c: setattr(
        c, "sni_callback", lambda s, n, x: names.append(n)))
    assert scanner.egress_ignores_destination(HOST, srv.port, 3.0) is True
    time.sleep(0.1)
    assert srv.connections == 1 and srv.requests == [] and names == [HOST]


def test_ac15_a_tls_refusal_also_means_something_answered(serve):
    srv = serve(tweak=lambda c: setattr(
        c, "sni_callback", lambda *a: ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME))
    assert scanner.egress_ignores_destination(HOST, srv.port, 3.0) is True


def test_egress_control_dials_the_family_it_is_asked_about(monkeypatch):
    dialled = []

    def refuse(address, *a, **kw):
        dialled.append(address)
        raise ConnectionRefusedError(111, "refused")
    monkeypatch.setattr(scanner, "_connect", refuse)
    for version in (4, 6):
        scanner.egress_ignores_destination(HOST, 8443, 1.0, version)
    assert dialled == [("127.0.0.1", 8443), ("::1", 8443)]


def test_egress_control_passes_when_nothing_answers():
    assert scanner.egress_ignores_destination(HOST, closed_port(), 1.0) is False
    with socket.create_server(("127.0.0.1", 0)) as silent:
        started = time.monotonic()
        assert scanner.egress_ignores_destination(HOST, silent.getsockname()[1], 0.5) is False
        assert time.monotonic() - started < 1.5


# --- fetch, judge and record together -----------------------------------------

def check(edge, *origins, control=lambda *a: False, timeout=5.0):
    """Run the engine with a loopback "edge" and loopback declared origins."""
    result = {"host": HOST, "port": edge.port, "ips": ["127.0.0.1"], "error": None,
              "attribution": {"state": "ATTRIBUTED", "vendor": "cloudflare", "role": "edge"},
              "exposure": {"exposure": "PROTECTED", "edge": "cloudflare", "reason": "x"}}
    declared = [OC.KnownOrigin(HOST, edge.port, "127.0.0.1", p) for p in origins]
    OC.run([result], declared, fetch=scanner.fetch_at, resolve=lambda n: {},
           egress_control=control, timeout=timeout)
    return result, declared


def test_ac1_open_origin_end_to_end(serve):
    edge, origin = serve(http(PAGE)), serve(http(PAGE))
    result, declared = check(edge, origin.port)
    exposure = result["exposure"]
    assert exposure["exposure"] == "ORIGIN_EXPOSED"
    assert exposure["confirmed_by"] == "direct-check"
    assert exposure["origin_checks"][0]["state"] == "serves-site"
    assert len(edge.requests) == 1 and len(origin.requests) == 1
    assert OC.unlocked_origins(declared, [result])
    assert "word399" not in repr(result)              # no body in the result tree


def test_ac4_ac5_locked_origins_end_to_end(serve, pki):
    edge = serve(http(PAGE))
    origins = [serve(tweak=require_client_cert(pki)), serve(http(NGINX_400, "400 Bad Request")),
               serve(http(b"no", "403 Forbidden"))]
    result, declared = check(edge, *(o.port for o in origins), closed_port())
    checks = result["exposure"]["origin_checks"]
    assert [c["state"] for c in checks] == ["refused"] * 3 + ["unreachable"]
    assert [c.get("refusal_basis") for c in checks] == [
        "client-certificate", "client-certificate", "http-status", None]
    assert result["exposure"]["exposure"] == "PROTECTED"
    assert OC.unlocked_origins(declared, [result]) == []
    assert len(edge.requests) == 1                    # one reference for all four


def test_ac15_egress_control_end_to_end(serve):
    edge, a, b = serve(http(PAGE)), serve(http(PAGE)), serve(http(b"", "403 Forbidden"))
    result, _ = check(edge, a.port, b.port, control=scanner.egress_ignores_destination)
    # the stand-in control address is loopback, where the origin itself answers
    assert [c["state"] for c in result["exposure"]["origin_checks"]] == ["unproven"] * 2
    assert result["exposure"]["exposure"] == "PROTECTED"


def test_ac17_dripping_origin_end_to_end(serve):
    def drip(tls):
        tls.sendall(http(b"", length=False))
        while True:
            tls.sendall(b"word ")
            time.sleep(0.05)
    result, _ = check(serve(http(PAGE)), serve(drip).port, timeout=1.0)
    assert result["exposure"]["origin_checks"][0]["state"] == "unproven"


@pytest.mark.parametrize("crypto", [
    pytest.param(True, marks=pytest.mark.skipif(not scanner.HAVE_CRYPTO,
                                                reason="needs cryptography")), False])
def test_ac25_certificate_identity_with_and_without_cryptography(
        serve, trusted, monkeypatch, crypto):
    """A 100-byte body needs certificate identity (A4), so this fails if the
    stdlib certificate path supplies none."""
    monkeypatch.setattr(scanner, "HAVE_CRYPTO", crypto)
    small = PAGE[:100]
    result, _ = check(serve(http(small), cert="leaf"), serve(http(small), cert="leaf").port)
    record = result["exposure"]["origin_checks"][0]
    assert record["state"] == "serves-site"
    assert record["identity"] == ["declared", "cert-verified", "same-leaf"]


def test_ac25_no_cryptography_and_unverified_gives_no_certificate_identity(serve, monkeypatch):
    monkeypatch.setattr(scanner, "HAVE_CRYPTO", False)
    result, _ = check(serve(http(PAGE)), serve(http(PAGE)).port)
    record = result["exposure"]["origin_checks"][0]
    assert record["state"] == "serves-site" and record["identity"] == ["declared"]
