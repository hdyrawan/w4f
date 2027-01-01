"""The `verify` record: what the --verify request showed, and the DIRECT reason that
depends on it. Nothing here may claim that a host has no WAF."""

from __future__ import annotations

import csv
import json
import re
import socket
import struct
import threading

import pytest

from conftest import requires_crypto
from test_request_filter import (HOSTILE, NO, OK, SCHEMA, net, page,  # noqa: F401 (fixtures)
                                 probe, raw_host, run, site)
from test_request_headers import EDGE, HOST
from w4f import cli, diff, exposure, report, scanner

START = "no CDN or WAF recognised; "
UNPROVEN = START + ("a silent WAF can't be ruled out (--verify can look for one, on systems "
                    "you may test)")
NOT_REFUSED = "the --verify request was not refused; that does not rule out a WAF"
REDIRECT = page("302 Found", b"", "Location: /login")


def unclear(why):
    return "--verify could not tell: " + exposure.VERIFY_WHY[why]


def record(**kw):
    return {"verify": kw}


# --- outcomes -----------------------------------------------------------------

@pytest.mark.parametrize("answer, want", [
    (page("403 Forbidden"), {"outcome": "request-filter", "probe": NO}),
    (page("403 Forbidden", b"<title>Attention Required! | Cloudflare</title>cloudflare"),
     {"outcome": "block-page", "probe": NO}),
    (page("200 OK"), {"outcome": "not-refused", "probe": OK}),
    (page("204 Empty"), {"outcome": "not-refused", "probe": "HTTP/1.1 204 Empty"}),
    (page("200 OK", b"<title>Blocked</title>"), {"outcome": "not-refused", "probe": OK}),
    (REDIRECT, {"outcome": "inconclusive", "probe": "HTTP/1.1 302 Found", "why": "redirected"}),
    (page("429 Slow"), {"outcome": "inconclusive", "probe": "HTTP/1.1 429 Slow",
                        "why": "rate-limited"}),
    *((page(s), {"outcome": "inconclusive", "probe": f"HTTP/1.1 {s}", "why": "other-status"})
      for s in ("400 Bad", "401 No", "404 No", "500 Oops", "503 Busy", "100 Go on")),
    (b"", {"outcome": "inconclusive", "why": "closed"}),
    (b"HTTP/1.1 403 Forbidden\r\nServer: ng", {"outcome": "inconclusive", "why": "closed"}),
    (b"SSH-2.0-x\r\n\r\n", {"outcome": "inconclusive", "why": "no-http"}),
    (ConnectionResetError("reset"), {"outcome": "inconclusive", "why": "closed"}),
    (TimeoutError("timed out"), {"outcome": "inconclusive", "why": "timed-out"}),
    (page("403 Forbidden", b"<title>Invalid Connection</title>fortinet"),
     {"outcome": "inconclusive", "probe": NO, "why": "own-side"}),
], ids=lambda a: repr(a)[:30])
def test_outcomes(raw_host, answer, want):  # noqa: F811
    def reply(data):
        if b"%3Cscript%3E" not in data:
            return page("200 OK")
        if isinstance(answer, Exception):
            raise answer
        return answer
    raw_host.replies[HOST] = reply
    r = probe()
    assert r["verify"] == want
    if r["exposure"]["exposure"] == "DIRECT":
        said = NOT_REFUSED if want["outcome"] == "not-refused" else unclear(want["why"])
        assert r["exposure"]["reason"] == START + said


@pytest.mark.parametrize("ordinary, answer, want", [
    (REDIRECT, REDIRECT, ("not-refused", None)),
    (page("304 Same"), REDIRECT, ("inconclusive", "redirected")),
    (page("404 No"), page("404 No"), ("inconclusive", "ordinary-refused")),
    (page("403 Forbidden"), page("403 Forbidden"), ("inconclusive", "ordinary-refused")),
    (page("403 Forbidden"), REDIRECT, ("inconclusive", "ordinary-refused")),
    (page("403 Forbidden"), page("429 Slow"), ("inconclusive", "rate-limited")),
    (page("403 Forbidden"), page("200 OK"), ("not-refused", None)),
    (b"", page("403 Forbidden"), ("inconclusive", "ordinary-refused"))])
def test_beside_the_ordinary_request(raw_host, ordinary, answer, want):  # noqa: F811
    def reply(data):
        if b"%3Cscript%3E" in data:
            return answer
        return ordinary if data.startswith(b"GET / ") else page("200 OK")
    raw_host.replies[HOST] = reply
    v = probe()["verify"]
    assert (v["outcome"], v.get("why")) == want


@pytest.mark.parametrize("kw", [{"path": "/login"}, {"do_http": False}])
def test_with_nothing_to_compare(raw_host, kw):  # noqa: F811
    assert probe(**kw)["verify"] == {"outcome": "inconclusive", "probe": NO,
                                     "why": "nothing-to-compare"}
    raw_host.replies[HOST] = page("200 OK")
    assert probe(**kw)["verify"]["outcome"] == "not-refused"     # 2xx needs no comparison


@pytest.mark.parametrize("own, code, why", [
    ({"pin_caveat": "x"}, NO, "own-side"), ({"interception": {"by": "x"}}, OK, "own-side"),
    ({"mtls": True}, NO, "ordinary-refused"), ({"error": "x"}, NO, "ordinary-refused")])
def test_what_else_is_known_about_the_host(own, code, why):
    v = scanner.verify_record(own, {"status": OK}, "/", None, code, "")
    assert (v["outcome"], v["why"]) == ("inconclusive", why)


def test_every_reason_has_words():
    for why, words in exposure.VERIFY_WHY.items():
        r = record(outcome="inconclusive", why=why)
        assert words and exposure.verify_text(r) == unclear(why)


def test_no_record_without_verify(raw_host):  # noqa: F811
    r = scanner.probe_one(HOST, "/", 1.0, True)
    assert "verify" not in r
    assert (r["exposure"]["exposure"], r["exposure"]["reason"]) == ("DIRECT", UNPROVEN)


# --- failures on a real socket ------------------------------------------------

@requires_crypto
@pytest.mark.parametrize("act, failure", [("close", "closed"), ("reset", "closed"),
                                          ("stall", "timed-out"), ("half", "timed-out"),
                                          ("plain", "no-connection")])
def test_failures_on_a_real_socket(act, failure):
    from conftest import LocalTLSServer
    tls = LocalTLSServer()
    ctx = tls._ctx
    done = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            raw, _ = listener.accept()
            if act == "plain":
                raw.recv(100)
                raw.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                raw.close()
                return
            with ctx.wrap_socket(raw, server_side=True) as s:
                s.recv(4096)
                if act == "half":
                    s.sendall(b"HTTP/1.1 403 Forbidden\r\nServer: ng")
                if act in ("half", "stall"):
                    done.wait(5)
                if act == "reset":
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        got = scanner._verify_probe("127.0.0.1", listener.getsockname()[1], 0.5)
        done.set()
        t.join(5)
    tls.close()
    assert got == (None, "", failure, "")


def test_a_refused_connection():
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    assert scanner._verify_probe("127.0.0.1", port, 1.0) == (None, "", "no-connection", "")


# --- reports ------------------------------------------------------------------

CASES = [(page("200 OK"), "not-refused", NOT_REFUSED),
         (page("429 Slow"), "inconclusive", unclear("rate-limited"))]


@pytest.mark.parametrize("answer, outcome, text", CASES)
@pytest.mark.parametrize("server", ["", "CF-Ray: a\r\n"])
def test_every_report_shows_it(raw_host, tmp_path, capsys, answer, outcome, text,  # noqa: F811
                               server):
    raw_host.replies[HOST] = site(f"HTTP/1.1 200 OK\r\n{server}\r\n".encode(), answer)
    _, out, files = run(tmp_path, capsys, "--verify")
    _, verbose, _ = run(tmp_path, capsys, "--verify", "-v")
    for shown in (out, verbose, files["md"], files["html"]):
        assert text in re.sub(r"\s+", " ", shown) or (shown is out and server)
    # A host that needs no details of its own has only its line in the table.
    assert f"verify: {outcome}" in out
    assert f'w4f_verify{{outcome="{outcome}"}} 1' in files["metrics"]
    assert 'w4f_verify{outcome="block-page"} 0' in files["metrics"]
    results = json.loads(files["sarif"])["runs"][0]["results"]
    assert all(x["properties"]["verify"]["outcome"] == outcome for x in results)
    unknown = [x for x in results if x["ruleId"] == "w4f/unknown-edge"]
    assert bool(unknown) is not bool(server)
    assert all(text in x["message"]["text"] for x in unknown)
    for shown in (out, verbose, *files.values()):
        assert not re.search("reache[sd] .{0,20}directly|answers directly|no WAF[^.]", shown)


@pytest.mark.parametrize("answer", [None, page("403 Forbidden", b"Attention Required! | Cloudflare")])
def test_a_finding_is_not_told_twice(raw_host, tmp_path, capsys, answer):  # noqa: F811
    raw_host.replies[HOST] = site(probe=answer)
    _, out, files = run(tmp_path, capsys, "--verify")
    assert "could not tell" not in out and "not refused" not in out
    assert "VERIFY" not in out and "**Verify**" not in files["md"]


def test_without_verify_no_report_mentions_it(raw_host, tmp_path, capsys):  # noqa: F811
    _, out, files = run(tmp_path, capsys, "-v")
    text = files.pop("json")
    assert "verify" not in text.replace(UNPROVEN, "")
    for shown in (out, *files.values()):
        assert not re.search("--verify|w4f_verify|VERIFY|\\*Verify", shown)
    assert list(csv.reader(files["csv"].splitlines()))[0][-1] == "request_filter"


def test_mixed_hosts_in_html_and_rollup():
    rs = [{"hostport": h, "verdict": [], **v} for h, v in (
        ("a:443", {}), ("b:443", record(outcome="not-refused")),
        ("c:443", record(outcome="block-page")))]
    html = report.html_doc(rs)
    assert html.count("<th>--verify</th>") == 1
    assert "<td>-</td></tr>" in html and "<td>block-page</td></tr>" in html
    assert "block-page 1 · not-refused 1" in report.fmt_rollup(rs)


@pytest.mark.parametrize("secret", [None, "someone-9f8e7d"])
def test_hostile_status_text(raw_host, tmp_path, capsys, secret):  # noqa: F811
    raw_host.replies[HOST] = site(probe=page(f"200 {secret} {HOSTILE}"))
    flags = ["--header", f"X-Tester: {secret}"] if secret else []
    _, out, files = run(tmp_path, capsys, "--verify", *flags)
    seen = json.loads(files["json"])[0]["verify"]
    assert seen["outcome"] == "not-refused" and len(seen["probe"]) == 120
    assert seen["probe"].startswith("HTTP/1.1 200 ")
    for where, content in {"out": out, **files}.items():
        assert "\x1b" not in content and "\\u001b" not in content and "\x07" not in content
        if secret:
            assert secret not in content
        if where in ("html", "md"):
            assert "<img" not in content


def test_our_own_words_survive_the_header_filter(raw_host):  # noqa: F811
    for secret, answer in (("not-refused", page("200 OK")), ("rate-limited", page("429 Slow"))):
        raw_host.replies[HOST] = site(probe=answer)
        r = probe(headers={"X-Tester": secret})
        assert secret in r["verify"].values() and exposure.verify_text(r)


# --- the record in files ------------------------------------------------------

@pytest.mark.parametrize("junk", [None, 1, "x", [], {}, {"outcome": "nope"}, {"outcome": []},
                                  {"outcome": None, "why": "closed"}])
def test_a_damaged_or_missing_record_reads_as_not_run(junk):
    r = {"hostport": "a:443", "ips": ["203.0.113.9"], "verdict": [], "verify": junk}
    assert exposure.verify_outcome(r) is None
    r["exposure"] = exposure.assess(r)
    assert r["exposure"]["reason"] == UNPROVEN
    assert "w4f_verify" not in report.metrics_doc([r])
    assert "--verify<" not in report.html_doc([r])
    for show in (report.fmt_block, report.fmt_compact_block, report._fmt_md_block):
        assert "could not tell" not in show(r)


@pytest.mark.parametrize("why", [None, 1, [], "nope"])
def test_an_unknown_reason_is_left_out(why):
    assert exposure.verify_text(record(outcome="inconclusive", why=why)) == "--verify could not tell"


def test_old_results_compare_as_before(raw_host):  # noqa: F811
    raw_host.replies[HOST] = page("200 OK")
    new = probe()
    old = {k: v for k, v in new.items() if k != "verify"}
    old["exposure"] = {**new["exposure"],
                       "reason": "no CDN/WAF edge recognised; traffic reaches the host directly"}
    for a, b in ((old, new), (new, old)):
        d = diff.diff_results([a], [b])
        assert d["regressions"] == 0 and not d["changed"]


@pytest.mark.parametrize("gate, code", [("block", 0), ("origin-exposed", 0), ("unknown-edge", 4)])
def test_gates_do_not_look_at_it(raw_host, tmp_path, capsys, gate, code):  # noqa: F811
    raw_host.replies[HOST] = b"HTTP/1.1 200 OK\r\n\r\n"
    for flags in ([], ["--verify"]):
        assert run(tmp_path, capsys, *flags, "--fail-on", gate)[0] == code


def test_schema(raw_host):  # noqa: F811
    jsonschema = pytest.importorskip("jsonschema")
    with open(SCHEMA, encoding="utf-8") as f:
        schema = json.load(f)
    spec = schema["$defs"]["host"]["properties"]["verify"]["properties"]
    assert set(spec["outcome"]["enum"]) == set(exposure.VERIFY_OUTCOMES)
    assert set(spec["why"]["enum"]) == set(exposure.VERIFY_WHY)
    for answer, _, _ in CASES:
        raw_host.replies[HOST] = site(probe=answer)
        r = json.loads(json.dumps(probe()))
        jsonschema.validate([r], schema)
        r["verify"]["outcome"] = "no-waf"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate([r], schema)


def test_the_probe_is_still_one_request(raw_host):  # noqa: F811
    for answer in (page("200 OK"), page("429 Slow"), REDIRECT):
        raw_host.sent.clear()
        raw_host.replies[HOST] = site(probe=answer)
        probe()
        assert len(raw_host.sent) == 2


def test_help_says_what_it_does_not_prove(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "does not rule out a WAF" in re.sub(r"\s+", " ", capsys.readouterr().out)


# --- redirects ------------------------------------------------------------------

def _moved(to):
    return page("302 Found", b"", f"Location: {to}")


@pytest.mark.parametrize("ordinary, answer, outcome", [
    ("/home", "/blocked.html", "inconclusive"),                  # sent somewhere else
    ("/login", "https://block.example.net/login", "inconclusive"),
    ("/home", "/home", "not-refused"),
    ("/home?a=1", "/home?q=%3Cscript%3E", "not-refused"),        # the query is often copied
    (f"https://{HOST}/home", "/home", "not-refused"),            # two spellings of one place
    (f"https://{HOST}:443/home", f"https://{HOST.upper()}/home", "not-refused"),
    ("/home", "https://[bad/", "inconclusive")])
def test_a_redirect_counts_as_accepted_only_to_the_same_place(raw_host, ordinary, answer, outcome):  # noqa: F811
    def reply(data):
        if b"%3Cscript%3E" in data.split(b"\r\n")[0] and b"verify" in data:
            return _moved(answer)
        return _moved(ordinary) if data.startswith(b"GET / ") else page("200 OK")
    raw_host.replies[HOST] = reply
    got = probe()
    assert got["verify"]["outcome"] == outcome
    assert got["verify"].get("why") == ("redirected" if outcome == "inconclusive" else None)
    assert got["exposure"]["exposure"] == "DIRECT"


def test_the_table_says_why_it_could_not_tell(raw_host):  # noqa: F811
    raw_host.replies[HOST] = lambda d: page("429 Slow") if b"%3Cscript%3E" in d else page("200 OK")
    assert "verify: inconclusive (rate-limited)" in report.fmt_summary_table([probe()])


@pytest.mark.parametrize("first, location, want", [
    ("/home", f"https://{HOST}:8443/home", "not-refused"),
    ("/home", f"https://{HOST}/home", "redirected"),                # port 443, not this one
    ("/home", "", "other-status"), ("", "", "other-status")])
def test_redirects_on_another_port_and_without_a_target(first, location, want):
    v = scanner.verify_record({"host": HOST, "port": 8443},
                              {"status": OK, "redirects": [first] if first else []},
                              "/", None, "HTTP/1.1 302 Found", "", location)
    assert v.get("why", v["outcome"]) == want
