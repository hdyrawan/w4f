"""--check-origin as a user or a pipeline sees it: flags, gates, every report.

"ACn" and "An" are the acceptance cases and review amendments of the origin
check. Probes, fetches, DNS and the egress control are stubbed, except in the
end-to-end tests, which use loopback TLS servers.
"""

from __future__ import annotations

import copy
import csv
import json
import os
import re
import shutil

import pytest

from test_origin_fetch import (  # noqa: F401 (fixtures)
    PAGE, http, no_packets_off_loopback, pki, serve)
from w4f import cli, diff, exposure, report, scanner
from w4f import origincheck as OC

HOST = "www.example.com"
EDGE_IP = "104.16.0.10"                              # inside a cloudflare range
ORIGIN, ORIGIN2 = "203.0.113.50", "203.0.113.51"
FORMATS = ("json", "md", "csv", "sarif", "html", "metrics")
SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "docs", "w4f.schema.json")


def probe(hostport, ips=(EDGE_IP,), headers=None, **kw):
    """A finished probe result, built by the real fingerprint and attribution."""
    host, port = scanner.split_hostport(hostport)
    r = {"host": host, "hostport": f"{host}:{port}", "port": port, "ips": list(ips),
         "resolved": {"ips": list(ips)}, "cname": [], "ptr": [], "error": None,
         "tls": {"tls_version": "TLSv1.3", "mtls": False, "cert": {}, "http": {
             "status": "HTTP/1.1 200 OK", "set-cookie-list": [],
             "headers": {"server": "cloudflare", "cf-ray": "x"} if headers is None else headers}},
         **kw}
    r["verdict"] = scanner.fingerprint(r)
    r["attribution"] = scanner.attribute(r)
    r["exposure"] = exposure.assess(r)
    return r


def answer(code=200, body=PAGE, **kw):
    return {"phase": "done", "error_kind": None, "status": f"HTTP/1.1 {code} X",
            "status_code": code, "headers": {}, "set-cookie-list": [], "title": "",
            "head_text": "", "body": body, "bytes_received": 500, "body_complete": True,
            "body_capped": False, "cert": None, "chain_verified": False,
            "leaf_sha256": "x", **kw}


CLOSED = answer(phase="connect", error_kind="refused", status="", status_code=None)


class World:
    """Everything cli.main() would reach over the network, scripted."""

    def __init__(self, monkeypatch, tmp_path, capsys):
        self.tmp, self.capsys = tmp_path, capsys
        self.probes, self.answers = {}, {}
        self.probed, self.fetched, self.controls = [], [], []
        internal = scanner._is_internal_literal
        monkeypatch.setattr(OC, "_is_internal_literal",
                            lambda a: not a.startswith("203.0.113.") and internal(a))
        monkeypatch.setattr(cli, "probe_one", self._probe)
        monkeypatch.setattr(scanner, "fetch_at", self._fetch)
        monkeypatch.setattr(scanner, "resolve", lambda name, **kw: {})
        monkeypatch.setattr(scanner, "egress_ignores_destination",
                            lambda *a: bool(self.controls.append(a)))

    def _probe(self, hostport, *a, **kw):
        self.probed.append(hostport)
        return copy.deepcopy(self.probes.get(hostport) or probe(hostport))

    def _fetch(self, host, port, addr, addr_port, path, timeout, *, allow_internal):
        self.fetched.append(addr)
        return {**self.answers.get(addr, answer()), "address": addr, "port": addr_port}

    def run(self, *argv, hosts=(HOST,)):
        """(exit code, stdout, stderr); every report is written to self.tmp."""
        argv = [x for h in hosts for x in ("--target", h)] + list(argv) + ["--no-banner"]
        argv += [x for f in FORMATS for x in (f"--{f}", str(self.tmp / f"out.{f}"))]
        code = cli.main(argv)
        out = self.capsys.readouterr()
        return code, out.out, out.err

    def text(self, fmt):
        return (self.tmp / f"out.{fmt}").read_text()

    def results(self):
        return json.loads(self.text("json"))

    def sarif(self):
        return json.loads(self.text("sarif"))["runs"][0]["results"]


@pytest.fixture
def world(monkeypatch, tmp_path, capsys):
    return World(monkeypatch, tmp_path, capsys)


def known(*addrs, host=HOST):
    return [x for a in addrs for x in ("--known-origin", f"{host}={a}")]


CHECK = ("--check-origin",)


# --- flags --------------------------------------------------------------------

@pytest.mark.parametrize("argv, says", [
    (known(ORIGIN), "need --check-origin"),
    (["--known-origins", "x"], "need --check-origin"),
    ([*CHECK, "--no-http"], "--no-http"),
    ([*CHECK, "--known-origin", "nonsense"], "expected HOST"),
    ([*CHECK, "--known-origin", ""], "expected HOST"),
    ([*CHECK, *known("203.0.113.50:0")], "invalid port"),
    ([*CHECK, *known(ORIGIN, host="other.example.com")], "not among the targets"),
    ([*CHECK, *known(ORIGIN, host=f"{HOST}:8443")], "not among the targets"),
    ([*CHECK, *known(*(f"203.0.113.{i}" for i in range(1, 18)))], "more than 16"),
    ([*CHECK, "--known-origins", "/nonexistent/file"], "No such file"),
    (["--fail-on", "origin-confirmed"], "needs --check-origin"),
    (["--fail-on", "cert-weak, Origin-Unlocked"], "needs --check-origin"),
    (["--fail-on", "any,origin-unlocked"], "needs --check-origin"),
    ([*CHECK, "--fail-on", "origin-unlocked"], "at least one --known-origin"),
])
def test_ac21_ac23_usage_errors_are_one_line_and_send_nothing(world, argv, says):
    code, out, err = world.run(*argv)
    assert code == 2 and out == ""
    assert says in err and err.count("\n") == 1 and err.startswith("error: ")
    assert world.probed == [] and world.fetched == []


@pytest.mark.parametrize("content, says", [
    (b"www.example.com\n", "line 1: expected"), (b"# nothing\n", "declares no origin"),
    (b"", "declares no origin"), (b"\xff\xfe\x00", "not UTF-8"),
    (b"www.example.com \x1b[2J\n", "line 1: ")])
def test_ac21_bad_known_origins_file(world, content, says):
    (world.tmp / "origins").write_bytes(content)
    code, _, err = world.run(*CHECK, "--known-origins", str(world.tmp / "origins"))
    assert code == 2 and says in err and err.count("\n") == 1 and "\x1b" not in err
    assert world.probed == []


@pytest.mark.parametrize("content, says", [
    ("{h} 203.0.113.77:http", "line 2: invalid port"),
    ("{h} 203.0.113.77/32", "line 2: malformed host or address"),
    ("{h} [203.0.113.77]", "line 2: malformed address"),
    ("{h} 203.0.113.77 extra", "line 2: expected HOST[:PORT] ADDR[:PORT]"),
    ("{h}=203.0.113.77", "line 2: expected HOST[:PORT] ADDR[:PORT]"),
    ("203.0.113.77 {h}", "line 2 of the --known-origins file"),       # columns swapped
    ("203-0-113-77.example.com 203.0.113.77", "line 2 of the --known-origins file"),
    ("\n".join(f"{{h}} 203.0.113.77:{i}" for i in range(1, 18)),
     "more than 16 known origins for one host (line 18 of the --known-origins file)"),
    ("{h} caf\xe9-203.0.113.77", "not UTF-8"),
])
def test_ac21_file_errors_never_repeat_the_content(world, content, says):
    """The file exists to keep addresses out of logs; its errors must too."""
    data = ("# origins\n" + content.format(h=HOST)).encode("latin-1")
    (world.tmp / "origins").write_bytes(data)
    code, out, err = world.run(*CHECK, "--known-origins", str(world.tmp / "origins"))
    assert code == 2 and says in err and err.count("\n") == 1
    shown = (out + err).replace(str(world.tmp), "")
    for part in ("203", "113", "77", "extra", "example.com"):
        assert part not in shown
    assert world.probed == []


def test_errors_about_a_typed_origin_still_name_it(world):
    _, _, err = world.run(*CHECK, *known("203.0.113.50:x"))
    assert "203.0.113.50:x" in err
    _, _, err = world.run(*CHECK, *known(ORIGIN, host="other.example.com"))
    assert "other.example.com:443" in err


def test_known_origins_file_and_flag_are_joined(world):
    (world.tmp / "origins").write_text(f"\ufeff# x\n{HOST} {ORIGIN}\n")
    world.run(*CHECK, "--known-origins", str(world.tmp / "origins"), *known(ORIGIN2))
    assert sorted(world.fetched) == sorted([EDGE_IP, ORIGIN, ORIGIN2])


def test_declaration_matches_the_target_whatever_its_case(world):
    code, *_ = world.run(*CHECK, *known(ORIGIN, host="WWW.Example.COM:443"))
    assert code == 0 and ORIGIN in world.fetched


def test_origin_is_still_short_for_origins():
    args = cli.build_parser().parse_args(["--origin"])
    assert args.origins is True and args.check_origin is False


def test_help_states_what_the_operator_must_know():
    text = " ".join(cli.build_parser().format_help().split())
    for phrase in ("OPT-IN active check", "authorised to test", "stale DNS record",
                   "outside the origin's allowlist", "never fetched unless --check-origin"):
        assert phrase in text


# --- without the flag ---------------------------------------------------------

def test_ac10_without_the_flag_nothing_is_sent_or_reported(world):
    world.probes[HOST] = probe(HOST, [EDGE_IP, ORIGIN], ptr=["x.compute.amazonaws.com"])
    _, out, _ = world.run()
    assert world.fetched == [] and world.controls == []
    assert list(world.results()[0]["exposure"]) == [
        "exposure", "edge", "reason", "origin_candidates"]
    for fmt in ("md", "html", "metrics", "sarif"):
        assert not re.search(r"origin.?check|origins serving", world.text(fmt), re.I), fmt
    assert "CHECKED" not in out and world.text("csv").splitlines()[1].endswith(",")


def test_ac23_any_without_the_flag_still_works(world):
    assert world.run("--fail-on", "any")[0] == 0


def test_host_with_nothing_to_check_reports_nothing(world):
    world.run(*CHECK)
    assert world.fetched == [] and "origin_checks" not in world.results()[0]["exposure"]
    assert "w4f_origin_checks" not in world.text("metrics")


# --- gates --------------------------------------------------------------------

@pytest.mark.parametrize("origin, gate, code", [
    (answer(), "origin-confirmed", 4), (answer(), "origin-unlocked", 4),
    (answer(403), "origin-confirmed", 0), (answer(403), "origin-unlocked", 0),
    (CLOSED, "origin-unlocked", 0),
    (answer(body=b"other " * 400), "origin-unlocked", 4),       # AC6
    (answer(body=b"other " * 400), "origin-confirmed", 0),
    (answer(), "any", 4), (answer(403), "any", 0), (answer(), "cert-expired,block", 0)])
def test_gates(world, monkeypatch, origin, gate, code):
    monkeypatch.setattr(cli, "HAVE_CRYPTO", True)
    world.answers[ORIGIN] = origin
    assert world.run(*CHECK, *known(ORIGIN), "--fail-on", gate)[0] == code


def test_a2_gate_fires_when_the_host_errored(world):
    world.probes[HOST] = probe(HOST, error="connect failed: timed out")
    code, out, err = world.run(*CHECK, *known(ORIGIN), "--fail-on", "origin-unlocked")
    assert code == 4 and "1 origin-unlocked" in err and world.fetched == []
    assert ORIGIN in out and "skipped" in out         # the errored host's block says so


@pytest.mark.parametrize("sabotage", ["checker", "name"])
def test_a2_gate_fires_when_nothing_usable_was_recorded(world, monkeypatch, sabotage):
    addr = ORIGIN
    if sabotage == "checker":
        monkeypatch.setattr(OC, "run", lambda *a, **kw: None)
    else:
        addr = "gone.example.com"
    code, _, err = world.run(*CHECK, *known(addr), "--fail-on", "origin-unlocked")
    assert code == 4 and "fail-on: 1 origin-unlocked" in err


def test_fail_on_hits_without_a_declared_set_reads_the_records():
    r = {"exposure": {"origin_checks": [{"source": "declared", "state": "unproven"}]}}
    assert cli.fail_on_hits([r, {}], ["origin-unlocked"]) == {"origin-unlocked": 1}


# --- flow ---------------------------------------------------------------------

def test_a1_promoted_host_stops_vouching_for_its_siblings(world):
    """www is promoted, so api (DIRECT) has no protected sibling left."""
    world.probes["api.example.com"] = probe("api.example.com", ["203.0.113.9"], {})
    hosts = (HOST, "api.example.com")
    world.run(hosts=hosts)
    before = {r["host"]: r["exposure"] for r in world.results()}
    assert before["api.example.com"]["protected_siblings"] == [HOST]
    world.run(*CHECK, *known(ORIGIN), hosts=hosts)
    after = {r["host"]: r["exposure"] for r in world.results()}
    assert after[HOST]["exposure"] == "ORIGIN_EXPOSED"
    assert "inconsistent" not in after["api.example.com"]
    assert "protected_siblings" not in after["api.example.com"]


def test_a1_promoted_host_becomes_inconsistent_with_a_protected_sibling(world):
    world.run(*CHECK, *known(ORIGIN), hosts=(HOST, "api.example.com"))
    promoted = next(r for r in world.results() if r["host"] == HOST)["exposure"]
    assert promoted["inconsistent"] and promoted["protected_siblings"] == ["api.example.com"]


def test_requests_are_paced_with_the_backoff_the_probe_earned(world, monkeypatch):
    limited = probe(HOST)
    limited["tls"]["http"]["status"] = "HTTP/1.1 429 X"
    world.probes[HOST] = limited
    world.answers[ORIGIN] = answer(503)
    slept = []
    monkeypatch.setattr(cli.time, "sleep", slept.append)
    world.run(*CHECK, *known(ORIGIN, ORIGIN2), "--delay", "0.5")
    # probe; then reference and first origin at the doubled delay; the origin's
    # own 503 doubles it again
    assert slept == [0.5, 1.0, 1.0, 2.0]


def test_backoff_survives_a_trailing_dot_in_the_target(world, monkeypatch):
    dotted = HOST + "."
    limited = probe(dotted)
    limited["tls"]["http"]["status"] = "HTTP/1.1 429 X"
    world.probes[dotted] = limited
    world.answers[EDGE_IP] = answer(503)
    slept = []
    monkeypatch.setattr(cli.time, "sleep", slept.append)
    world.run(*CHECK, *known(ORIGIN), "--delay", "1", hosts=(dotted,))
    assert slept == [1.0, 2.0, 4.0]


# --- partial DNS answers, through the real resolver code ----------------------

def resolver_with(monkeypatch, aaaa, dnspython):
    """scanner.resolve() with A answering and AAAA failing as given."""
    import socket
    errors = {"timeout": (socket.EAI_AGAIN, "LifetimeTimeout"),
              "servfail": (socket.EAI_AGAIN, "NoNameservers"),
              "none": (socket.EAI_NODATA, "NoAnswer")}
    eai, name = errors[aaaa]

    def getaddrinfo(host, port, family=0, *a, **kw):
        if family == socket.AF_INET6:
            raise socket.gaierror(eai, "x")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ORIGIN, 0))]

    class Resolver:
        class resolver:
            @staticmethod
            def resolve(host, qtype):
                if qtype != "A":
                    raise type(name if qtype == "AAAA" else "NoAnswer", (Exception,), {})("x")
                return type("Answer", (list,), {"canonical_name": host})([ORIGIN])
        class reversename:
            from_address = staticmethod(lambda ip: ip)

    def no_ptr(ip):
        raise socket.herror()
    monkeypatch.setattr(scanner, "HAVE_DNS", dnspython)
    monkeypatch.setattr(scanner, "_DNS", Resolver)
    monkeypatch.setattr(scanner, "_query_https_rr", lambda host: None)
    monkeypatch.setattr(scanner.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(scanner.socket, "gethostbyaddr", no_ptr)


REAL_RESOLVE, REAL_PROBE = scanner.resolve, scanner.probe_one


@pytest.mark.parametrize("dnspython", [True, False])
@pytest.mark.parametrize("aaaa, code", [("timeout", 4), ("servfail", 4), ("none", 0)])
def test_half_answered_lookup_fails_the_gate(world, monkeypatch, aaaa, code, dnspython):
    resolver_with(monkeypatch, aaaa, dnspython)
    monkeypatch.setattr(scanner, "resolve", REAL_RESOLVE)
    world.answers[ORIGIN] = answer(403)
    got, out, _ = world.run(*CHECK, *known("lb.example.com"), "--fail-on", "origin-unlocked")
    assert got == code and ("may be missing" in out) is (code == 4)


@pytest.mark.parametrize("dnspython", [True, False])
def test_partial_dns_reaches_the_result_only_with_the_flag(monkeypatch, dnspython):
    resolver_with(monkeypatch, "timeout", dnspython)
    asked = []
    lookup = scanner.socket.getaddrinfo
    monkeypatch.setattr(scanner.socket, "getaddrinfo",
                        lambda *a, **kw: asked.append(a[2:]) or lookup(*a, **kw))
    monkeypatch.setattr(scanner, "tls_probe", lambda *a: {"tls_error": "x", "http": None})
    plain = REAL_PROBE(HOST, "/", 1.0, True)
    assert "family_errors" not in plain["resolved"] and "family_errors" not in str(plain)
    assert all(not extra for extra in asked)          # the default lookup is unchanged
    flagged = REAL_PROBE(HOST, "/", 1.0, True, dns_failures=True)
    assert flagged["resolved"]["family_errors"] == {"AAAA": "dns-timeout"}


def test_cli_asks_for_dns_failures_only_with_the_flag(world, monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "probe_one",
                        lambda h, *a, **kw: seen.append(kw) or probe(h))
    world.run()
    world.run(*CHECK)
    assert seen == [{}, {"dns_failures": True}]


# --- reports ------------------------------------------------------------------

@pytest.fixture
def mixed(world):
    """One host with a serving, a refusing, an unreachable and a different origin."""
    world.answers.update({ORIGIN2: answer(403), "203.0.113.52": CLOSED,
                          "203.0.113.53": answer(body=b"other " * 400)})
    world.code, world.out, world.err = world.run(
        *CHECK, *known(ORIGIN, ORIGIN2, "203.0.113.52", "203.0.113.53", "10.0.0.5"))
    return world


STATES = {ORIGIN: "serves-site", ORIGIN2: "refused", "203.0.113.52": "unreachable",
          "203.0.113.53": "unproven", "10.0.0.5": "skipped"}


@pytest.mark.parametrize("where", ["console", "md", "html"])
def test_every_check_is_shown_with_its_reason(mixed, where):
    text = mixed.out if where == "console" else mixed.text(where)
    for c in mixed.results()[0]["exposure"]["origin_checks"]:
        assert STATES[c["address"]] == c["state"]
        assert f"{c['address']}:443" in text and c["state"] in text and c["reason"] in text
    assert "basis: http-status" in text
    assert "refused from this vantage" in text and "not reachable from this vantage" in text
    assert "body identical to the edge response" in text


def test_nothing_is_ever_called_locked_or_secure(mixed):
    for text in (mixed.out, *(mixed.text(f) for f in FORMATS)):
        assert not re.search(r"\b(locked|secure|secured)\b", text, re.I)


def test_console_block(mixed):
    assert f"EXPOSURE ORIGIN EXPOSED — {ORIGIN}:443 served this site directly" in mixed.out
    line = next(x for x in mixed.out.splitlines() if "CHECKED" in x)
    assert line.split() == ["CHECKED", f"{ORIGIN}:443", "serves-site", "declared"]


def test_verbose_block_has_the_checks_too(world):
    _, out, _ = world.run(*CHECK, *known(ORIGIN), "-v")
    assert "ORIGIN EXPOSED" in out and f"CHECKED {ORIGIN}:443" in out


@pytest.mark.parametrize("code", [403, 404])
def test_any_check_earns_a_detail_block(world, code):
    world.answers[ORIGIN] = answer(code)
    _, out, _ = world.run(*CHECK, *known(ORIGIN))
    assert "CHECKED" in out and ("ORIGIN-UNPROVEN" in out) is (code == 404)


def test_declared_name_and_ipv6_are_labelled():
    lines = report._with_origin_checks("x", {"exposure": {"origin_checks": [
        {"address": "2001:db8::5", "port": 444, "source": "declared",
         "declared_as": "lb.example.com", "state": "refused", "reason": "r"},
        {"address": None, "port": 443, "source": "declared", "declared_as": "gone.example.com",
         "state": "skipped", "reason": "r"}]}})
    assert "[2001:db8::5]:444" in lines and "declared as lb.example.com" in lines
    assert "gone.example.com:443" in lines


def test_markdown_states_the_proven_exposure(mixed):
    assert f"- **Exposure**: ORIGIN EXPOSED — {ORIGIN}:443 served this site" in mixed.text("md")


def test_rollup_counts_checks_only_when_some_ran(world):
    hosts = (HOST, "api.example.com")
    _, out, _ = world.run(hosts=hosts)
    assert "vantage" not in out
    _, out, _ = world.run(*CHECK, *known(ORIGIN), hosts=hosts)
    assert re.search(r"origins +serves-site 1 +\(from this vantage\)", out)


def test_csv_column_is_last_and_holds_the_worst_state(mixed):
    rows = list(csv.reader(mixed.text("csv").splitlines()))
    assert rows[0][-2] == "origin_check" and rows[1][-2] == "serves-site"


def test_metrics_count_every_state(mixed):
    text = mixed.text("metrics")
    for state in STATES.values():
        assert f'w4f_origin_checks{{state="{state}"}} 1' in text
    assert 'w4f_origin_checks{state="edge"} 0' in text and "vantage" in text


def test_ac24_one_exposure_result_per_host(mixed):
    found = {r["ruleId"]: r for r in mixed.sarif()}
    assert len(found) == len(mixed.sarif()) and "w4f/origin-exposed" not in found
    assert found["w4f/origin-confirmed"]["level"] == "error"
    assert f"{ORIGIN}:443" in found["w4f/origin-confirmed"]["message"]["text"]
    unproven = found["w4f/origin-unproven"]
    assert unproven["level"] == "note"
    assert "203.0.113.53:443" in unproven["message"]["text"]
    assert "10.0.0.5:443 skipped (internal address" in unproven["message"]["text"]
    assert ORIGIN2 not in unproven["message"]["text"]


def test_ac24_passive_exposure_keeps_its_own_rule(world):
    world.probes[HOST] = probe(HOST, ["203.0.113.9"], {"server": "cloudflare"},
                               ptr=["x.compute.amazonaws.com"])
    world.answers[ORIGIN] = answer(403)
    world.run(*CHECK, *known(ORIGIN))
    rules = [r["ruleId"] for r in world.sarif()]
    assert rules.count("w4f/origin-exposed") == 1 and "w4f/origin-confirmed" not in rules


def test_ac24_output_contract_and_schema(mixed):
    from test_output_contract import _assert_consumer_contract
    for r in mixed.results():
        _assert_consumer_contract(r)
    with open(SCHEMA, encoding="utf-8") as f:
        schema = json.load(f)
    check = schema["$defs"]["origin_check"]["properties"]
    assert check["state"]["enum"] == list(OC.STATE_ORDER)
    assert set(check["refusal_basis"]["enum"]) == set(OC._BASIS_TEXT)
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(mixed.results(), schema)
    broken = mixed.results()
    broken[0]["exposure"]["origin_checks"][0]["state"] = "nonsense"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(broken, schema)


HOSTILE = "\x1b[2J\x07<img src=x onerror=alert(1)>|[x](http://evil.example)"


def test_ac18_hostile_text_is_neutral_in_every_output(world):
    """The one remote string a check repeats is the header that betrays an edge."""
    world.answers[ORIGIN] = answer(headers={"cf-ray": HOSTILE}, status=f"HTTP/1.1 200 {HOSTILE}")
    _, out, err = world.run(*CHECK, *known(ORIGIN))
    assert world.results()[0]["exposure"]["origin_checks"][0]["state"] == "edge"
    assert "onerror" in out and "onerror" in world.text("html")     # it did get there
    for text in (out, err, *(world.text(f) for f in FORMATS)):
        assert "\x1b" not in text and "\x07" not in text and "\\u001b" not in text
    assert "<img" not in world.text("html") and "<img" not in world.text("md")
    assert "[x](http" not in world.text("md")


def test_ac18_renderers_do_not_trust_a_record_from_a_file():
    r = probe(HOST)
    r["exposure"]["origin_checks"] = [None, {
        "address": HOSTILE, "port": HOSTILE, "source": HOSTILE, "declared_as": HOSTILE,
        "state": "refused", "reason": HOSTILE, "refusal_basis": HOSTILE, "evidence": [HOSTILE]}]
    for render in (report.fmt_block, report.fmt_compact_block):
        assert "\x1b" not in render(r)
    for doc in (report.html_doc([r]), report.md_doc([r])):
        assert "<img" not in doc and "\x1b" not in doc


# --- baseline -----------------------------------------------------------------

def scanned(states, exp="PROTECTED", confirmed=False):
    e = {"exposure": exp, "origin_checks": [
        {"address": a, "port": 443, "source": "declared", "state": s} for a, s in states.items()]}
    if confirmed:
        e["confirmed_by"] = "direct-check"
    return {"hostport": f"{HOST}:443", "exposure": e,
            "attribution": {"state": "ATTRIBUTED", "vendor": "cloudflare"}}


def changes(old, new):
    d = diff.diff_results([old], [new])
    found = [c for h in d["changed"] for c in h["changes"]]
    return d, {c["field"]: c for c in found}


def test_ac22_refused_to_serving_exits_3(world):
    world.answers[ORIGIN] = answer(403)
    world.run(*CHECK, *known(ORIGIN))
    baseline = world.tmp / "baseline.json"
    baseline.write_text(world.text("json"))
    args = (*CHECK, *known(ORIGIN), "--baseline", str(baseline))
    assert world.run(*args)[0] == 0
    world.answers[ORIGIN] = answer()
    code, out, _ = world.run(*args)
    assert code == 3
    assert f"origin_check: {ORIGIN}:443 refused → serves-site  (from this vantage)" in out


def test_ac22_second_serving_address_on_an_exposed_host_is_a_regression():
    d, found = changes(scanned({ORIGIN: "serves-site"}, "ORIGIN_EXPOSED", True),
                       scanned({ORIGIN: "serves-site", ORIGIN2: "serves-site"},
                               "ORIGIN_EXPOSED", True))
    assert d["regressions"] == 1 and found["origin_check"]["address"] == f"{ORIGIN2}:443"


@pytest.mark.parametrize("new, direction", [
    ({ORIGIN: "refused"}, "improved"), ({ORIGIN: "unreachable"}, "improved"),
    ({}, "lateral"), ({ORIGIN: "unproven"}, "lateral"), ({ORIGIN: "skipped"}, "lateral"),
    ({ORIGIN: "edge"}, "lateral"), ({ORIGIN2: "refused"}, "lateral")])
def test_ac22_proven_exposure_is_improved_only_when_rechecked(new, direction):
    d, found = changes(scanned({ORIGIN: "serves-site"}, "ORIGIN_EXPOSED", True), scanned(new))
    assert found["exposure"]["direction"] == direction
    assert d["improved"] == (direction == "improved") and d["regressions"] == 0


def test_ac22_every_serving_address_must_be_closed():
    old = scanned({ORIGIN: "serves-site", ORIGIN2: "serves-site"}, "ORIGIN_EXPOSED", True)
    assert changes(old, scanned({ORIGIN: "refused", ORIGIN2: "unproven"}))[0]["improved"] == 0
    assert changes(old, scanned({ORIGIN: "refused", ORIGIN2: "refused"}))[0]["improved"] == 1


def test_ac22_proven_exposure_without_a_usable_record_is_not_improved():
    old = scanned({}, "ORIGIN_EXPOSED", True)
    assert changes(old, scanned({ORIGIN: "refused"}))[1]["exposure"]["direction"] == "lateral"


@pytest.mark.parametrize("old, new, reported", [
    ("refused", "unproven", True), ("unreachable", "skipped", True), ("refused", None, True),
    ("refused", "unreachable", False), ("unproven", "refused", False), (None, "refused", False)])
def test_losing_a_proof_is_a_change_not_a_regression(old, new, reported):
    d, found = changes(scanned({ORIGIN: old} if old else {}), scanned({ORIGIN: new} if new else {}))
    assert ("origin_check" in found) is reported and d["regressions"] == 0
    report.fmt_diff(d)


def test_older_and_malformed_baselines_do_not_raise():
    new = scanned({ORIGIN: "refused"}, "ORIGIN_EXPOSED", True)
    for checks in (None, "x", 7, {}, [None, 3, {}, {"state": ["x"]}, {"state": "nonsense"},
                                     {"state": "refused", "address": [1], "port": {}},
                                     {"state": "refused", "address": "\x1b[2J", "port": "\x1b"}]):
        old = scanned({}, "ORIGIN_EXPOSED", True)
        old["exposure"]["origin_checks"] = checks
        for a, b in ((old, new), (new, old)):
            assert "\x1b" not in report.fmt_diff(diff.diff_results([a], [b]))
    plain = scanned({})
    del plain["exposure"]["origin_checks"]
    assert diff.diff_results([plain], [scanned({ORIGIN: "refused"})])["changed"] == []


# --- end to end ---------------------------------------------------------------

@pytest.mark.skipif(not shutil.which("openssl"), reason="needs the openssl binary")
def test_end_to_end_against_loopback_servers(serve, monkeypatch, tmp_path, capsys):  # noqa: F811
    monkeypatch.setattr(scanner, "resolve",
                        lambda name, **kw: {"ips": ["127.0.0.1"], "ptr": []})
    controls = []
    monkeypatch.setattr(scanner, "egress_ignores_destination",
                        lambda *a: bool(controls.append(a)))
    edge = serve(http(PAGE, "200 OK", "Server: cloudflare", "CF-RAY: abc-FRA"))
    opened = serve(http(PAGE, "200 OK", "Server: nginx"))
    refusing = serve(http(b"no", "403 Forbidden"))
    target = f"127.0.0.1:{edge.port}"

    def run(*origins, gate):
        return cli.main(["--target", target, "--check-origin", "--fail-on", gate,
                         "--json", str(tmp_path / "o.json"), *(
                             x for o in origins
                             for x in ("--known-origin", f"{target}=127.0.0.1:{o.port}"))])

    assert run(opened, refusing, gate="origin-confirmed") == 4
    assert (len(edge.requests), len(opened.requests), len(refusing.requests)) == (2, 1, 1)
    assert len(controls) == 2                         # one per origin port
    found = json.loads((tmp_path / "o.json").read_text())[0]["exposure"]
    assert found["exposure"] == "ORIGIN_EXPOSED" and found["confirmed_by"] == "direct-check"
    assert [c["state"] for c in found["origin_checks"]] == ["serves-site", "refused"]
    assert "ORIGIN EXPOSED" in capsys.readouterr().out
    assert run(opened, refusing, gate="origin-unlocked") == 4
    assert run(refusing, gate="origin-unlocked,origin-confirmed") == 0
