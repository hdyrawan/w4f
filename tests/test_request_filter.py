"""--verify is refused where an ordinary request is accepted, and no page names a
product: w4f says that something filters requests, and nothing more."""

from __future__ import annotations

import copy
import csv
import json
import os
import re

import pytest

from test_request_headers import EDGE, HOST, ORIGIN, Net, net  # noqa: F401 (fixture)
from w4f import cli, diff, exposure, report, scanner
from w4f.scanner import request_filter

OK = "HTTP/1.1 200 OK"
NO = "HTTP/1.1 403 Forbidden"
STOCK = b"<html><head><title>403 Forbidden</title></head><body>nginx</body></html>"
FORMATS = ("json", "md", "csv", "sarif", "html", "metrics")
SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "docs", "w4f.schema.json")


def page(status, body=STOCK, *headers):
    return "\r\n".join([f"HTTP/1.1 {status}", "Server: nginx", *headers,
                        f"Content-Length: {len(body)}", "", ""]).encode("latin-1") + body


def site(ordinary=None, probe=None):
    """A server that answers the --verify request differently from any other."""
    ordinary, probe = ordinary or page("200 OK"), probe or page("403 Forbidden")
    return lambda data: probe if b"%3Cscript%3E" in data else ordinary


@pytest.fixture
def raw_host(net, monkeypatch):  # noqa: F811
    """A host on an address that says nothing about an edge."""
    monkeypatch.setattr(scanner, "resolve", lambda h, **k: {
        "ips": ["203.0.113.9"], "ptr": [], "ptr_by_ip": {}, "cname": []})
    net.replies[HOST] = site()
    return net


def probe(path="/", do_http=True, **kw):
    return scanner.probe_one(HOST, path, 1.0, do_http, verify=True, **kw)


# --- calibration --------------------------------------------------------------

@pytest.mark.parametrize("status", ["403 Forbidden", "406 Not Acceptable", "501 Not Implemented",
                                    "403"])
def test_statuses_that_count(raw_host, status):
    raw_host.replies[HOST] = site(probe=page(status))
    r = probe()
    assert r["request_filter"] == {"source": "verify", "ordinary": OK, "probe": f"HTTP/1.1 {status}"}
    assert "block" not in r and r["exposure"]["exposure"] == "EDGE_UNVERIFIED"


@pytest.mark.parametrize("answer", [
    page(s) for s in ("200 OK", "204 No Content", "301 Moved", "400 Bad Request", "401 No",
                      "404 Not Found", "405 No", "410 Gone", "418 Teapot", "422 No", "429 Slow",
                      "444 x", "451 x", "500 Oops", "502 x", "503 Busy", "504 x", "520 x")
] + [b"", b"HTTP/1.1 403 Forbidden\r\nServer: ng", b"403 Forbidden\r\n\r\n", b"SSH-2.0-x\r\n\r\n",
     b"HTTP/x 403 Forbidden\r\n\r\n", b"HTTP/1.1 4033 x\r\n\r\n",
     ConnectionResetError("reset"), TimeoutError("timed out")], ids=lambda a: repr(a)[:28])
def test_probe_answers_that_stay_silent(raw_host, answer):
    def reply(data):
        if b"%3Cscript%3E" not in data:
            return page("200 OK")
        if isinstance(answer, Exception):
            raise answer
        return answer
    raw_host.replies[HOST] = reply
    r = probe()
    assert "request_filter" not in r and r["exposure"]["exposure"] == "DIRECT"


@pytest.mark.parametrize("status, accepted", [
    ("200 OK", True), ("204 No Content", True), ("206 Partial", True), ("300 Choices", True),
    ("304 Same", True), ("400 Bad", False), ("401 No", False), ("403 Forbidden", False),
    ("404 Not Found", False), ("406 No", False), ("429 Slow", False), ("500 Oops", False),
    ("501 No", False), ("503 Busy", False)])
def test_the_ordinary_request_must_be_accepted(raw_host, status, accepted):
    raw_host.replies[HOST] = site(ordinary=page(status))
    assert ("request_filter" in probe()) is accepted


def test_an_errored_or_certificate_demanding_host_is_silent(raw_host):
    for message in ("timed out", "tlsv13 alert certificate required"):
        def reply(data, message=message):
            if b"%3Cscript%3E" in data:
                return page("403 Forbidden")
            raise OSError(message)
        raw_host.replies[HOST] = reply
        assert "request_filter" not in probe()
    for own in ({"mtls": True}, {"error": "x"}, {"block": {"vendor": "x"}}):
        assert request_filter(own, {"status": OK}, "/", NO) is None


@pytest.mark.parametrize("path, found", [("/", True), ("/login", False), ("/?a=1", False),
                                         ("//", False), ("", False)])
def test_only_the_root_path_is_comparable(raw_host, path, found):
    assert ("request_filter" in probe(path)) is found


def test_without_http_or_verify_there_is_nothing_to_compare(raw_host):
    assert "request_filter" not in probe(do_http=False)
    r = scanner.probe_one(HOST, "/", 1.0, True)
    assert "request_filter" not in r and r["exposure"]["exposure"] == "DIRECT"
    assert not any(b"script" in data for _, data in raw_host.sent[-1:])


@pytest.mark.parametrize("target, final, found", [
    ("https://www.example.com/home", "200 OK", True), ("/home", "200 OK", True),
    ("https://other.example.net/", "200 OK", True), ("http://www.example.com/", None, True),
    ("https://other.example.net/", "403 Forbidden", False), ("/home", "404 Not Found", False)])
def test_a_redirect_is_acceptance_by_the_scanned_host(raw_host, target, final, found):
    hop = page("302 Found", b"", f"Location: {target}")

    def reply(data):
        if b"%3Cscript%3E" in data:
            return page("403 Forbidden")
        return hop if data.startswith(b"GET / ") else page(final)
    raw_host.replies[HOST] = reply
    raw_host.replies["other.example.net"] = page(final or "200 OK")
    r = probe()
    assert (r.get("request_filter") or {}).get("ordinary") == ("redirect" if found else None)


@pytest.mark.parametrize("own_side", [{"interception": {"by": "x"}}, {"pin_caveat": "x"}])
def test_a_filter_on_our_own_side_is_not_the_hosts(own_side):
    assert request_filter({}, {"status": OK}, "/", NO)
    assert request_filter(own_side, {"status": OK}, "/", NO) is None


def test_interception_found_by_the_probe_itself(raw_host):
    raw_host.replies[HOST] = site(probe=page(
        "403 Forbidden", b"<title>Invalid Connection</title>fortinet"))
    r = probe()
    assert r["interception"] and "request_filter" not in r


def test_a_named_block_page_wins(raw_host):
    raw_host.replies[HOST] = site(probe=page(
        "403 Forbidden", b"<title>Attention Required! | Cloudflare</title>cloudflare"))
    r = probe()
    assert r["block"]["vendor"] == "cloudflare" and "request_filter" not in r
    assert r["exposure"]["exposure"] == "PROTECTED"


def test_no_extra_request_and_the_same_payload(raw_host):
    probe()
    plain = [d for _, d in raw_host.sent]
    assert len(plain) == 2
    assert plain[1].startswith(b"GET /?q=%3Cscript%3Everify%28%29%3B%3C%2Fscript%3E"
                               b"&z=1%27%20OR%20%271%27%3D%271 HTTP/1.1\r\n")


# --- exposure and what builds on it -------------------------------------------

def test_exposure_says_what_was_compared_and_names_nobody(raw_host):
    r = probe()
    e = r["exposure"]
    assert (e["exposure"], e["edge"]) == ("EDGE_UNVERIFIED", None)
    assert "200 for an ordinary one, 403 for the --verify one" in e["reason"]
    assert "confirmed_by" not in e
    plain = scanner.probe_one(HOST, "/", 1.0, True)
    assert r["attribution"] == plain["attribution"] and r["verdict"] == plain["verdict"]


@pytest.mark.parametrize("headers, ips, state", [
    (["CF-Ray: a-FRA"], [EDGE], "PROTECTED"),
    (["CF-Ray: a-FRA"], ["203.0.113.9"], "EDGE_UNVERIFIED"),
    (["Server: cloudflare"], ["203.0.113.9"], None)])
def test_other_states_are_unchanged_but_the_finding_is_recorded(net, monkeypatch, headers,  # noqa: F811
                                                                ips, state):
    monkeypatch.setattr(scanner, "resolve", lambda h, **k: {
        "ips": ips, "ptr": [], "ptr_by_ip": {}, "cname": []})
    net.replies[HOST] = site(ordinary=page("200 OK", STOCK, *headers))
    plain, r = scanner.probe_one(HOST, "/", 1.0, True), probe()
    assert r["request_filter"] and r["exposure"] == plain["exposure"]
    assert state in (None, r["exposure"]["exposure"])


@pytest.mark.parametrize("junk", [None, "x", 7, [], {}, {"ordinary": OK}, {"probe": NO},
                                  {"ordinary": "HTTP/1.1 2000 x", "probe": NO},
                                  {"ordinary": None, "probe": {"a": 1}}])
def test_a_malformed_record_is_ignored(junk):
    r = {"ips": ["203.0.113.9"], "request_filter": junk, "attribution": {"state": "UNKNOWN"}}
    assert exposure.assess(r)["exposure"] == "DIRECT" and not exposure.filter_is_all_we_know(r)
    r.update(hostport="a:443", exposure=exposure.assess(r))
    for render in (report.fmt_block, report.fmt_compact_block):
        assert "FILTER" not in render(r)


def run(tmp_path, capsys, *argv):
    """(exit code, stdout, {format: text}) of a CLI run with every report."""
    out = [x for f in FORMATS for x in (f"--{f}", str(tmp_path / f"o.{f}"))]
    code = cli.main(["--target", HOST, "--no-banner", *out, *argv])
    return code, capsys.readouterr().out, {f: (tmp_path / f"o.{f}").read_text() for f in FORMATS}


def test_an_unnamed_filter_is_not_an_edge_to_bypass(raw_host, tmp_path, capsys):
    """A declared origin serves the site, but nobody knows of an edge around it."""
    raw_host.replies["203.0.113.9"] = raw_host.replies[ORIGIN] = page("200 OK", b"word " * 400)
    code, out, files = run(tmp_path, capsys, "--verify", "--check-origin", "--known-origin",
                           f"{HOST}={ORIGIN}", "--fail-on", "origin-exposed")
    e = json.loads(files["json"])[0]["exposure"]
    assert e["origin_checks"] and e["exposure"] == "EDGE_UNVERIFIED" and "confirmed_by" not in e
    assert code == 0
    from w4f import origincheck
    r = json.loads(files["json"])[0]
    origincheck.apply(r, [{"address": ORIGIN, "port": 443, "state": "serves-site", "reason": "x"}])
    assert r["exposure"]["exposure"] == "EDGE_UNVERIFIED" and "confirmed_by" not in r["exposure"]


def test_a_known_edge_can_still_be_bypassed_when_a_filter_is_seen_too(raw_host):
    from w4f import origincheck
    raw_host.replies[HOST] = site(ordinary=page("200 OK", STOCK, "CF-Ray: a-FRA"))
    r = probe()
    assert r["request_filter"] and not exposure.filter_is_all_we_know(r)
    origincheck.apply(r, [{"address": ORIGIN, "port": 443, "state": "serves-site", "reason": "x"}])
    assert r["exposure"]["exposure"] == "ORIGIN_EXPOSED"


def test_origin_leads_are_not_sought_around_an_unnamed_filter(raw_host):
    r = probe()
    r["cert"] = {"san": "a.example.com, b.example.com"}
    r["tls"]["cert"] = r["cert"]
    exposure.find_origin_candidates([r], lambda name: pytest.fail("looked up a sibling"))


def test_baseline(raw_host):
    found, plain = probe(), scanner.probe_one(HOST, "/", 1.0, True)

    def change(old, new):
        d = diff.diff_results([old], [new])
        return d["regressions"], [c.get("direction") for h in d["changed"] for c in h["changes"]]
    assert change(plain, found) == (0, ["lateral"])
    assert change(found, plain) == (1, ["regressed"])       # gone, or --verify not used
    assert change(found, found) == (0, [])
    named = copy.deepcopy(plain)
    named["block"] = {"vendor": "fortiweb", "source": "verify"}
    named["exposure"] = exposure.assess(named)
    assert change(named, plain)[0] == 1                     # a named page behaves the same


@pytest.mark.parametrize("gate, code", [
    ("block", 0), ("origin-exposed", 0), ("unknown-edge", 4)])
def test_gates(raw_host, tmp_path, capsys, gate, code):
    raw_host.replies[HOST] = site(ordinary=b"HTTP/1.1 200 OK\r\n\r\n")      # nothing recognised
    assert run(tmp_path, capsys, "--verify", "--fail-on", gate)[0] == code


# --- reports ------------------------------------------------------------------

@pytest.mark.parametrize("server", [b"", b"Server: nginx\r\n", b"CF-Ray: a\r\n"])
def test_every_report_shows_it(raw_host, tmp_path, capsys, server):
    raw_host.replies[HOST] = site(ordinary=b"HTTP/1.1 200 OK\r\n" + server + b"\r\n")
    _, out, files = run(tmp_path, capsys, "--verify")
    _, verbose, _ = run(tmp_path, capsys, "--verify", "-v")
    seen = 'an ordinary request for "/" got 200, the --verify request got 403'
    means = "possibly the application itself; not identified"
    for text in (out, verbose, files["md"], files["html"].replace("&quot;", '"')):
        assert seen in text and means in text
    assert "REQUEST-FILTER" in out and "REQUEST-FILTER" in files["html"]
    assert "w4f_request_filter 1" in files["metrics"]
    rows = list(csv.DictReader(files["csv"].splitlines()))
    assert rows[0]["request_filter"] == "200->403" and list(rows[0])[-1] == "request_filter"
    assert rows[0]["block"] == ""
    result, = [x for x in json.loads(files["sarif"])["runs"][0]["results"]
               if x["ruleId"] == "w4f/request-filter"]
    assert result["level"] == "note" and seen in result["message"]["text"]
    assert result["properties"]["request_filter"]["probe"] == NO
    for text in (out, verbose, *files.values()):
        assert "reaches the host directly" not in text and "DIRECT" not in re.sub(
            r'state="DIRECT"} 0|exp-DIRECT', "", text)


def test_no_report_mentions_it_without_the_finding(raw_host, tmp_path, capsys):
    raw_host.replies[HOST] = site(probe=page("200 OK"))
    for flags in ([], ["--verify"]):
        _, out, files = run(tmp_path, capsys, "-v", *flags)
        header, row = csv.reader(files.pop("csv").splitlines())
        assert header[-1] == "request_filter" and row[-1] == ""
        for text in (out, *files.values()):
            assert not re.search("request_filter|w4f/request-filter|FILTER", text)


def test_rollup_counts_hosts(raw_host):
    r = probe()
    plain = scanner.probe_one(HOST, "/", 1.0, True)
    assert report._risk_sort_key(r) < report._risk_sort_key(plain)
    assert "REQUEST-FILTER 2" in report.fmt_rollup([r, r])


def test_schema(raw_host):
    with open(SCHEMA, encoding="utf-8") as f:
        schema = json.load(f)
    jsonschema = pytest.importorskip("jsonschema")
    r = probe()
    exposure.annotate([r])
    jsonschema.validate([json.loads(json.dumps(r))], schema)
    r["request_filter"]["source"] = "passive"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate([json.loads(json.dumps(r))], schema)


HOSTILE = "\x1b[2J\x07<img src=x onerror=alert(1)>|[x](http://evil.example) =cmd " + "A" * 300


@pytest.mark.parametrize("secret", [None, "someone-9f8e7d", "redirect", "verify"])
def test_hostile_status_text(raw_host, tmp_path, capsys, secret):
    text = HOSTILE if secret is None else f"who is {secret} {HOSTILE}"
    raw_host.replies[HOST] = site(page(f"200 {text}"), page(f"403 {text}"))
    flags = ["--header", f"X-Tester: {secret}"] if secret else []
    _, out, files = run(tmp_path, capsys, "--verify", *flags)
    found = json.loads(files["json"])[0]["request_filter"]
    assert found["source"] == "verify" and len(found["probe"]) == 120
    assert found["probe"].startswith("HTTP/1.1 403 ") and found["ordinary"].startswith("HTTP/1.1 200 ")
    if secret:
        assert secret not in found["probe"] and "[redacted]" in found["probe"]
    for where, content in {"out": out, **files}.items():
        assert "\x1b" not in content and "\\u001b" not in content and "\x07" not in content
        if where in ("html", "md"):
            assert "<img" not in content
    assert "200->403" in files["csv"]


def test_our_own_words_survive_the_header_filter(raw_host):
    raw_host.replies[HOST] = site(ordinary=page("302 Found", b"", "Location: http://x.example/"))
    r = probe(headers={"X-Tester": "redirect"})
    assert r["request_filter"]["ordinary"] == "redirect" and report._filter_text(r)


# --- an unnamed filter must not hide that an edge is missing --------------------

def _edge(state="PROTECTED"):
    return {"host": HOST, "hostport": f"{HOST}:443", "error": None, "ips": ["104.16.0.10"],
            "exposure": {"exposure": state, "edge": "cloudflare"},
            "attribution": {"state": "ATTRIBUTED", "vendor": "cloudflare", "role": "edge"}}


@pytest.mark.parametrize("before", ["PROTECTED", "EDGE_UNVERIFIED"])
def test_losing_a_known_edge_is_a_regression_with_or_without_verify(raw_host, before):
    for now in (probe(), scanner.probe_one(HOST, "/", 1.0, True)):
        d = diff.diff_results([_edge(before)], [now])
        assert d["regressions"] == 1 and diff.has_regressions(d)


def test_a_protected_sibling_still_marks_the_host_inconsistent(raw_host):
    found = probe()
    assert found["exposure"]["exposure"] == "EDGE_UNVERIFIED"
    sibling = {**_edge(), "host": f"www.{HOST}"}
    exposure.annotate([found, sibling])
    exposure.annotate([found, sibling])                     # safe to repeat
    assert found["exposure"]["inconsistent"] is True
    assert found["exposure"]["protected_siblings"] == [f"www.{HOST}"]


def test_a_named_but_unconfirmed_edge_is_not_marked_inconsistent():
    r = _edge("EDGE_UNVERIFIED")
    exposure.annotate([r, {**_edge(), "host": f"www.{HOST}"}])
    assert "inconsistent" not in r["exposure"]


def test_the_console_puts_the_finding_before_clean_hosts(raw_host):
    edged = {**_edge(), "verdict": [{"vendor": "cloudflare", "categories": ["netblock"]}]}
    assert cli._risk_rank({**edged, "request_filter": probe()["request_filter"]}) < cli._risk_rank(edged)


@pytest.mark.parametrize("damage", [{"attribution": "x"}, {"attribution": 3}, {"attribution": ["x"]}, {"ips": 3}])
def test_a_damaged_baseline_does_not_stop_the_comparison(raw_host, damage):
    found = probe()
    assert found["exposure"]["exposure"] == "EDGE_UNVERIFIED"
    diff.diff_results([{**found, **damage}], [found])
