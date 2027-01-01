"""Origin check logic, with the fetcher, resolver and egress control injected.

"ACn" and "An" are the acceptance cases and review amendments of the origin
check. Socket-level cases are in test_origin_fetch.py.
"""

from __future__ import annotations

import json
import threading
import time

import pytest

from w4f import origincheck as OC

HOST = "www.example.com"
EDGE_IP, EDGE_IP2 = "104.16.0.10", "104.16.0.11"      # inside a cloudflare range
ORIGIN, ORIGIN2 = "203.0.113.50", "203.0.113.51"
ORIGIN6 = "2001:db8::50"
WORDS = [f"word{i}" for i in range(400)]
PAGE = " ".join(WORDS).encode()
PUBLIC = {"issuer": "commonName=R1", "issuer_org": "Example CA", "subject": f"commonName={HOST}",
          "san": HOST, "publicly_issued": True}
PRIVATE = {**PUBLIC, "issuer_org": "Corp Gateway", "publicly_issued": False}


@pytest.fixture(autouse=True)
def documentation_addresses_count_as_public(monkeypatch):
    """The documentation ranges are not globally routable, so the real check
    would treat every example origin as internal."""
    real = OC._is_internal_literal
    monkeypatch.setattr(OC, "_is_internal_literal",
                        lambda a: not a.startswith(("203.0.113.", "192.0.2.", "2001:db8:")) and real(a))


def resp(code=200, body=PAGE, addr=ORIGIN, **kw):
    headers = {k.lower(): v for k, v in kw.pop("headers", {}).items()}
    return {"address": addr, "port": 443, "phase": "done", "error_kind": None,
            "status": f"HTTP/1.1 {code} X", "status_code": code, "headers": headers,
            "set-cookie-list": [], "title": "", "head_text": "", "body": body,
            "bytes_received": 200 + len(body), "body_complete": True, "body_capped": False,
            "cert": None, "chain_verified": False, "leaf_sha256": "origin-leaf", **kw}


def failed(phase, kind, **kw):
    return {**resp(body=b""), "status": "", "status_code": None, "phase": phase,
            "error_kind": kind, "bytes_received": 0, "body_complete": False, **kw}


REF = resp(addr=EDGE_IP, leaf_sha256="edge-leaf")


def judge(obs, ref=REF, source="declared", edges=("cloudflare",), **kw):
    return OC.judge(HOST, ref, obs, source=source, edges=edges, **kw)


def host(ips=(EDGE_IP,), vendor="cloudflare", state="PROTECTED", **kw):
    exposure = {"exposure": state, "edge": vendor, "reason": "passive",
                **kw.pop("exposure", {})}
    return {"host": HOST, "port": 443, "ips": list(ips), "error": None,
            "attribution": {"state": "ATTRIBUTED" if vendor else "UNKNOWN", "vendor": vendor,
                            "role": "edge" if vendor else None},
            "exposure": exposure, **kw}


def known(*addrs, host=HOST):
    return [OC.parse_known_origin(f"{host}={a}") for a in addrs]


class Net:
    """Scripted fetcher, resolver and egress control that record their calls."""

    def __init__(self, answers=None, dns=None, intercepts=False, ref=REF):
        self.answers, self.dns = answers or {}, dns or {}
        self.intercepts, self.ref = intercepts, ref
        self.fetched, self.controls, self.internal = [], [], []

    def fetch(self, host, port, addr, addr_port, path, timeout, *, allow_internal):
        self.fetched.append(addr)
        self.internal.append(allow_internal)
        answer = self.answers.get(addr, self.ref)
        if isinstance(answer, Exception):
            raise answer
        return {**answer, "address": addr, "port": addr_port}

    def resolve(self, name):
        answer = self.dns.get(name, {})
        if isinstance(answer, Exception):
            raise answer
        return answer

    def control(self, host, port, timeout, version=4):
        self.controls.append((host, port, version))
        if isinstance(self.intercepts, Exception):
            raise self.intercepts
        return self.intercepts

    def run(self, results, declared=(), **kw):
        OC.run(results, declared, fetch=self.fetch, resolve=self.resolve,
               egress_control=self.control, **kw)
        return [c for r in results for c in r["exposure"].get("origin_checks", [])]


def states(checks):
    return {c["address"]: c["state"] for c in checks}


# --- serves-site --------------------------------------------------------------

def test_ac1_declared_origin_with_the_same_page_is_exposed():
    r, declared = host(), known(ORIGIN)
    net = Net({ORIGIN: resp()})
    checks = net.run([r], declared)
    assert checks == [{
        "address": ORIGIN, "port": 443, "source": "declared", "declared_as": ORIGIN,
        "state": "serves-site", "status": "HTTP/1.1 200 X", "identity": ["declared"],
        "content": {"match": "exact", "ratio": 1.0},
        "reason": "served this site directly, bypassing cloudflare",
        "evidence": ["body identical to the edge response"]}]
    e = r["exposure"]
    assert (e["exposure"], e["passive_exposure"], e["confirmed_by"]) == (
        "ORIGIN_EXPOSED", "PROTECTED", "direct-check")
    assert e["reason"] == f"{ORIGIN}:443 served this site directly, bypassing cloudflare"
    assert e["origin_reference"] == {"address": EDGE_IP, "status": "HTTP/1.1 200 X"}
    assert net.fetched == [EDGE_IP, ORIGIN]
    assert OC.unlocked_origins(declared, [r])[0]["state"] == "serves-site"
    json.dumps(r)                                     # no bytes reach the tree


def test_ac2_script_injected_by_the_edge_still_matches():
    injected = PAGE[:800] + b"<script>var a=1;load('/x.js')</script>" + PAGE[800:]
    v = judge(resp(), ref={**REF, "body": injected})
    assert v["state"] == "serves-site" and v["content"]["match"] == "similar"
    assert 0.9 <= v["content"]["ratio"] < 1.0


def test_ac3_unknown_ipv6_next_to_the_edge_is_checked_and_promoted():
    r = host([EDGE_IP, ORIGIN6])
    net = Net({ORIGIN6: resp()})
    check, = net.run([r])
    assert (check["source"], check["state"]) == ("rrset-unconfirmed", "serves-site")
    assert check["identity"] == ["own-address"]
    assert r["exposure"]["exposure"] == "ORIGIN_EXPOSED"
    assert r["exposure"]["reason"].startswith(f"[{ORIGIN6}]:443 ")


@pytest.mark.parametrize("before, after, confirmed", [
    ("PROTECTED", "ORIGIN_EXPOSED", True), ("EDGE_UNVERIFIED", "ORIGIN_EXPOSED", True),
    ("ORIGIN_EXPOSED", "ORIGIN_EXPOSED", True), ("DIRECT", "DIRECT", False),
    ("UNKNOWN", "UNKNOWN", False)])
def test_only_edge_states_are_promoted(before, after, confirmed):
    r = host(state=before)
    OC.apply(r, [{"address": ORIGIN, "port": 443, "state": "serves-site", "reason": "x"}])
    assert r["exposure"]["exposure"] == after
    assert ("confirmed_by" in r["exposure"]) is confirmed
    assert r["exposure"].get("passive_exposure") == (before if confirmed else None)


@pytest.mark.parametrize("state", ["refused", "unreachable", "edge", "unproven", "skipped"])
def test_no_other_state_changes_the_exposure(state):
    r = host()
    OC.apply(r, [{"address": ORIGIN, "port": 443, "state": state, "reason": "x"}])
    assert r["exposure"]["exposure"] == "PROTECTED" and r["error"] is None
    assert "confirmed_by" not in r["exposure"]


def test_without_an_edge_only_a_declared_origin_can_serve_the_site():
    cert = {"cert": PUBLIC, "chain_verified": True}
    assert judge(resp(**cert), source="san", edges=())["state"] == "unproven"
    v = judge(resp(), edges=())
    assert v["state"] == "serves-site" and "bypassing" not in v["reason"]


# --- content ------------------------------------------------------------------

def test_ac6_a_different_page_is_unproven_and_fails_the_gate():
    r, declared = host(), known(ORIGIN)
    other = " ".join(f"other{i}" for i in range(400)).encode()
    check, = Net({ORIGIN: resp(body=other)}).run([r], declared)
    assert check["state"] == "unproven" and check["content"] == {"match": "none", "ratio": 0.0}
    assert r["exposure"]["exposure"] == "PROTECTED"
    assert OC.unlocked_origins(declared, [r])[0]["state"] == "unproven"


@pytest.mark.parametrize("size, state", [(1023, "unproven"), (1024, "serves-site")])
@pytest.mark.parametrize("edge_adds", [b"", b" tail"], ids=["exact", "similar"])
def test_a4_small_body_floor_covers_both_routes(size, state, edge_adds):
    body = PAGE[:size]
    assert judge(resp(body=body), ref={**REF, "body": body + edge_adds})["state"] == state


def test_a4_certificate_identity_lifts_the_floor():
    small = {"body": PAGE[:200]}
    ref = {**REF, **small}
    assert judge(resp(**small), ref=ref)["state"] == "unproven"
    assert judge(resp(**small, cert=PUBLIC, chain_verified=True), ref=ref)["state"] == "serves-site"
    assert judge(resp(**small, cert=PUBLIC, leaf_sha256="edge-leaf"), ref=ref)["state"] == "serves-site"


def test_a4_own_address_does_not_lift_the_floor():
    small = PAGE[:1023]
    v = judge(resp(body=small), ref={**REF, "body": small}, source="rrset")
    assert v["state"] == "unproven"


def test_exact_match_needs_both_bodies_whole_or_both_capped():
    compressed = {"headers": {"Content-Encoding": "gzip"}}      # rules out similarity
    ref = {**REF, "headers": {"content-encoding": "gzip"}}
    cut, capped = {"body_complete": False}, {"body_complete": False, "body_capped": True}
    assert judge(resp(**compressed), ref=ref)["content"]["match"] == "exact"
    assert judge(resp(**compressed, **cut), ref={**ref, **cut})["state"] == "unproven"
    assert judge(resp(**compressed, **capped), ref=ref)["state"] == "unproven"
    both = judge(resp(**compressed, **capped), ref={**ref, **capped})
    assert both["state"] == "serves-site" and both["evidence"][0].startswith("first ")


def test_compressed_bodies_are_never_called_similar():
    v = judge(resp(body=PAGE + b" x", headers={"Content-Encoding": "br"}))
    assert v["state"] == "unproven" and "compressed" in v["reason"]


@pytest.mark.parametrize("code", [404, 500, 204])
def test_body_match_needs_a_2xx_with_a_body(code):
    body = b"" if code == 204 else PAGE
    assert judge(resp(code, body), ref={**REF, **resp(code, body)})["state"] == "unproven"


def test_status_codes_must_agree():
    assert judge(resp(206))["state"] == "unproven"


def test_similarity_thresholds():
    def page(shared, total=400):
        return " ".join(WORDS[:shared] + [f"x{i}" for i in range(total - shared)]).encode()
    assert judge(resp(body=page(370)))["state"] == "serves-site"
    assert judge(resp(body=page(355)))["state"] == "unproven"       # under 90%
    assert judge(resp(body=" ".join(WORDS[:190]).encode()))["state"] == "unproven"  # size
    few = (b"padding-" * 200)                                       # two distinct tokens
    assert judge(resp(body=few + b"a"), ref={**REF, "body": few})["state"] == "unproven"


@pytest.mark.parametrize("body", [
    b"a " * 32768, b"a" * 65536, b"<title" * 10900, bytes(range(256)) * 256,
    " ".join(map(str, range(12000))).encode()])
def test_ac17_similarity_is_fast_on_hostile_input(body):
    started = time.monotonic()
    OC.similarity(body, body[::-1])
    assert time.monotonic() - started < 1.0


def redirect(location, **kw):
    return resp(301, b"", headers={"Location": location}, **kw)


@pytest.mark.parametrize("source, cert, state", [
    ("declared", {}, "serves-site"),
    ("rrset", {}, "unproven"), ("rrset-unconfirmed", {}, "unproven"),
    ("rrset", {"cert": PUBLIC, "chain_verified": True}, "serves-site"),
    ("san", {"cert": PUBLIC, "leaf_sha256": "edge-leaf"}, "serves-site")])
def test_a3_redirect_needs_more_than_an_own_address(source, cert, state):
    ref = {**REF, **redirect("https://www.example.com/home", addr=EDGE_IP,
                             leaf_sha256="edge-leaf")}
    assert judge(redirect("/home", **cert), ref=ref, source=source)["state"] == state


@pytest.mark.parametrize("location", ["https://www.example.com/other", "http://www.example.com/",
                                      "https://h:99999/", "//[", "", "https://example.com/"])
def test_redirect_to_another_place_is_unproven(location):
    assert judge(redirect(location), ref=redirect("https://www.example.com/"))["state"] == "unproven"


# --- identity -----------------------------------------------------------------

def test_ac14_san_address_with_an_untrusted_certificate_is_unproven():
    v = judge(resp(cert={**PRIVATE, "issuer_org": ""}), source="san")
    assert v["state"] == "unproven" and v["identity"] == [] and "declare it" in v["reason"]


def test_certificate_from_an_unknown_issuer_is_no_identity():
    """Verified only by the local store: the mark of a re-signing box."""
    v = judge(resp(cert=PRIVATE, chain_verified=True, leaf_sha256="edge-leaf"), source="san")
    assert v["state"] == "unproven" and v["identity"] == []


@pytest.mark.parametrize("issuer, identity", [
    ("DigiCert Inc", ["cert-verified"]), ("Corp Gateway", []), ("", [])])
def test_ac25_unreadable_issuance_marks_fall_back_to_the_issuer_name(issuer, identity):
    cert = {**PUBLIC, "issuer_org": issuer, "publicly_issued": None}
    assert judge(resp(cert=cert, chain_verified=True), source="san")["identity"] == identity


def test_shared_default_certificate_is_no_identity():
    cert = {**PUBLIC, "san": "default.example.net"}
    v = judge(resp(cert=cert, leaf_sha256="edge-leaf"), source="san")
    assert v["state"] == "unproven" and v["identity"] == []


# --- refused and unreachable --------------------------------------------------

@pytest.mark.parametrize("obs, basis", [
    (failed("request", "client-cert-required"), "client-certificate"),
    (resp(400, b"<center>No required SSL certificate was sent</center>"), "client-certificate"),
    (resp(401), "http-status"), (resp(403), "http-status"), (resp(421), "http-status"),
    (failed("request", "closed"), "connection-closed"),
    (failed("tls", "sni-rejected"), "sni-rejected")])
def test_ac4_a5_refusal_basis(obs, basis):
    r, declared = host(), known(ORIGIN)
    check, = Net({ORIGIN: obs}).run([r], declared)
    assert (check["state"], check["refusal_basis"]) == ("refused", basis)
    assert "from this vantage" in check["reason"] and check["evidence"]
    assert OC.unlocked_origins(declared, [r]) == []
    assert r["exposure"]["exposure"] == "PROTECTED"


@pytest.mark.parametrize("obs", [
    resp(400, b"Bad Request"), resp(404), resp(429), resp(503),
    failed("tls", "tls-failure"), failed("tls", "closed"), failed("tls", "timeout"),
    failed("tls", "reconnect-failed"), failed("request", "timeout"),
    failed("request", "tls-failure"), failed("request", "malformed"),
    failed("request", "closed", bytes_received=20)])
def test_other_failures_are_not_refusals(obs):
    v = judge(obs)
    assert v["state"] == "unproven" and "refusal_basis" not in v


@pytest.mark.parametrize("kind", ["refused", "timeout"])
def test_ac5_no_tcp_connection_is_unreachable(kind):
    v = judge(failed("connect", kind))
    assert v["state"] == "unreachable" and "from this vantage" in v["reason"]


@pytest.mark.parametrize("kind", ["network-unreachable", "other"])
def test_ac9_a_local_network_problem_is_unproven(kind):
    assert judge(failed("connect", kind))["state"] == "unproven"


@pytest.mark.parametrize("ref", [
    resp(c) for c in (400, 401, 403, 407, 421, 429, 406, 418, 419, 494, 501, 503, 500, 502)
] + [failed("connect", "timeout"), failed("tls", "tls-failure"), None])
@pytest.mark.parametrize("obs", [resp(403), failed("connect", "refused"), resp()])
def test_ac7_ac8_nothing_is_proven_without_a_working_reference(ref, obs):
    assert judge(obs, ref=ref)["state"] == "unproven"


@pytest.mark.parametrize("code", [200, 301, 404])
def test_working_reference_statuses(code):
    assert judge(resp(403), ref=resp(code))["state"] == "refused"


@pytest.mark.parametrize("ref", [
    resp(cert={**PRIVATE, "issuer_org": "Fortinet"}),
    resp(body=b"fortinet " * 200, title="Invalid Connection")])
def test_intercepted_reference_is_not_a_reference(ref):
    v = judge(resp(403), ref=ref)
    assert v["state"] == "unproven" and "intercepted" in v["reason"]


def test_block_page_served_with_200_is_not_a_reference():
    page = resp(title="Attention Required!", body=b"cloudflare " * 200)
    assert judge(resp(403), ref=page)["state"] == "unproven"


# --- the edge, other edges, and the scanner's own path ------------------------

@pytest.mark.parametrize("code", [200, 403])
def test_ac11_edge_header_means_edge(code):
    v = judge(resp(code, headers={"CF-Ray": "abc-FRA"}))
    assert v["state"] == "edge" and "cf-ray" in v["evidence"][0]


def test_ptr_of_the_edge_means_edge():
    assert judge(resp(), ptrs=["x.cloudflare.com"])["state"] == "edge"


@pytest.mark.parametrize("edges", [("cloudflare",), ("aws-cloudfront",)])
def test_ac12_origin_load_balancer_is_not_an_edge(edges):
    obs = resp(headers={"Server": "awselb/2.0"}, cert=PUBLIC, chain_verified=True)
    for source in ("declared", "rrset"):
        v = judge(obs, edges=edges, source=source)
        assert v["state"] == "serves-site" and "aws-elb" not in str(v["evidence"])


def test_load_balancer_that_is_the_edge_still_counts_as_edge():
    assert judge(resp(headers={"Server": "awselb/2.0"}), edges=("aws-elb",))["state"] == "edge"


def test_ac13_the_edges_own_origin_ca_does_not_make_it_the_edge():
    cert = {**PRIVATE, "issuer_org": "CloudFlare, Inc.",
            "issuer": "organizationName=CloudFlare, Inc."}
    assert judge(resp(cert=cert))["state"] == "serves-site"


def test_another_edge_blocks_a_discovered_address_but_not_a_declared_one():
    obs = resp(headers={"X-Served-By": "cache-fra-1", "X-Timer": "S1,VS0"},
               cert=PUBLIC, chain_verified=True)
    assert judge(obs, source="rrset")["state"] == "unproven"
    v = judge(obs)
    assert v["state"] == "serves-site" and any("fastly" in e for e in v["evidence"])


def test_platform_carrier_counts_as_the_edge():
    assert "aws-global-accelerator" in OC.edge_vendors(host(vendor="netlify"))


def test_ambiguous_candidates_all_count_as_the_edge():
    r = host(vendor=None)
    r["attribution"] = {"state": "AMBIGUOUS", "vendor": None, "candidates": [
        {"vendor": "cloudflare", "role": "edge"}, {"vendor": "fastly", "role": "edge"}]}
    assert OC.edge_vendors(r) == ["cloudflare", "fastly"]


def test_origin_software_is_never_the_edge():
    assert OC.edge_vendors(host(vendor="nginx", state="DIRECT")) == []


@pytest.mark.parametrize("obs", [
    resp(cert={**PRIVATE, "issuer_org": "Fortinet"}),
    resp(403, b"fortinet", title="Invalid Connection")])
def test_answer_from_a_middlebox_is_unproven(obs):
    assert judge(obs)["state"] == "unproven"


def test_the_reference_address_cannot_bypass_itself():
    r = host([ORIGIN], vendor=None, state="DIRECT")
    net = Net()
    check, = net.run([r], known(ORIGIN))
    assert check["state"] == "unproven" and net.fetched == [ORIGIN]     # one GET, not two


def test_ac15_failed_egress_control_withdraws_every_claim():
    r = host()
    net = Net({ORIGIN: resp(), ORIGIN2: resp(403)}, intercepts=True)
    checks = net.run([r], known(ORIGIN, ORIGIN2))
    assert states(checks) == {ORIGIN: "unproven", ORIGIN2: "unproven"}
    assert all("refusal_basis" not in c for c in checks)
    assert r["exposure"]["exposure"] == "PROTECTED" and len(net.controls) == 1


def test_ac15_egress_control_that_crashes_has_not_passed():
    check, = Net({ORIGIN: resp()}, intercepts=RuntimeError("x")).run([host()], known(ORIGIN))
    assert check["state"] == "unproven"


def test_egress_control_runs_once_per_host_port_and_family_and_only_when_needed():
    hosts = [{**host(), "host": h} for h in ("a.example.com", "a.example.com", "b.example.com")]
    declared = [d for h in ("a.example.com", "b.example.com") for d in known(
        ORIGIN, ORIGIN2, f"{ORIGIN}:8443", ORIGIN6, host=h)]
    net = Net({ORIGIN: resp(), ORIGIN2: resp(403), ORIGIN6: resp()})
    assert {c["state"] for c in net.run(hosts, declared)} == {"serves-site", "refused"}
    assert sorted(net.controls) == sorted(
        (f"{h}.example.com", p, v) for h in "ab" for p, v in ((443, 4), (8443, 4), (443, 6)))
    quiet = Net({ORIGIN: failed("connect", "refused")})
    quiet.run([host()], known(ORIGIN))
    assert quiet.controls == []


# --- which addresses are contacted --------------------------------------------

@pytest.mark.parametrize("extra", [
    {"interception": {"by": "x"}}, {"pin_caveat": "x"}, {"error": "DNS did not resolve"},
    {"ips": []}])
def test_ac16_a_host_that_cannot_be_judged_is_not_contacted(extra):
    r, declared = {**host([EDGE_IP, ORIGIN6]), **extra}, known(ORIGIN, "origin.example.com")
    net = Net(dns={"origin.example.com": RuntimeError("must not be asked")})
    checks = net.run([r], declared)
    assert {c["state"] for c in checks} == {"skipped"} and len(checks) >= 2
    assert net.fetched == [] and net.controls == []
    assert len(OC.unlocked_origins(declared, [r])) == 2


@pytest.mark.parametrize("addr", ["169.254.169.254", "10.0.0.1", "::ffff:10.0.0.1"])
def test_ac19_discovered_internal_address_is_skipped(addr):
    r = host(exposure={"origin_candidates": [{"name": "a.example.com", "ips": [addr]}]})
    net = Net()
    check, = net.run([r])
    assert (check["source"], check["state"]) == ("san", "skipped") and net.fetched == []


def test_declared_internal_address_needs_an_internal_target():
    public = Net()
    check, = public.run([host()], known("10.0.0.5"))
    assert check["state"] == "skipped" and public.fetched == []
    mixed = Net()
    assert mixed.run([host([EDGE_IP, "10.0.0.9"])], known("10.0.0.5"))[0]["state"] == "skipped"
    assert mixed.fetched == []
    internal = Net({"10.0.0.5": resp()})
    assert internal.run([host(["10.0.0.9"])], known("10.0.0.5"))[0]["state"] == "serves-site"
    assert internal.internal == [True, True] and public.internal == []


def test_a_public_target_never_lets_the_fetcher_dial_an_internal_address():
    net = Net({ORIGIN: resp()})
    net.run([host()], known(ORIGIN))
    assert net.internal == [False, False]


def test_discovered_internal_address_is_skipped_on_an_internal_target_too():
    r = host(["10.0.0.9"], exposure={"origin_candidates": [
        {"name": "a.example.com", "ips": ["10.0.0.7"]}]})
    net = Net()
    check, = net.run([r])
    assert check["state"] == "skipped" and net.fetched == []


def test_address_in_the_edge_range_is_edge_without_contact():
    net = Net()
    check, = net.run([host()], known(EDGE_IP2))
    assert check["state"] == "edge" and net.fetched == []


def test_reference_goes_to_the_edge_address_of_a_mixed_record():
    low_origin, high_edge = "192.0.2.50", "198.41.128.10"     # the origin sorts first
    net = Net({low_origin: resp()})
    net.run([host([low_origin, high_edge])])
    assert net.fetched == [high_edge, low_origin]


def test_discovered_sources_are_deduplicated_and_declared_wins():
    r = host([EDGE_IP, ORIGIN, ORIGIN2], exposure={"origin_candidates": [
        {"name": HOST, "ips": [ORIGIN2], "via": "rrset"},
        {"name": "a.example.com", "ips": [ORIGIN, ORIGIN2, "203.0.113.60"]}]})
    checks = Net().run([r], known(ORIGIN))
    assert [(c["address"], c["source"]) for c in checks] == [
        (ORIGIN, "declared"), (ORIGIN2, "rrset"), ("203.0.113.60", "san")]


def test_discovered_addresses_over_the_limit_are_recorded():
    ips = [f"203.0.113.{i}" for i in range(1, 7)]
    net = Net({ip: resp() for ip in ips})
    checks = net.run([host([EDGE_IP, *ips])])
    assert [c["state"] for c in checks] == ["serves-site"] * 4 + ["skipped"] * 2
    assert len(net.fetched) == 5


def test_declared_name_with_too_many_addresses_cannot_pass():
    ips = [f"203.0.113.{i}" for i in range(1, 6)]
    r, declared = host(), known("lb.example.com")
    net = Net({ip: resp(403) for ip in ips}, dns={"lb.example.com": {"ips": ips[::-1]}})
    checks = net.run([r], declared)
    assert [c["state"] for c in checks] == ["refused"] * 4 + ["skipped"]
    assert {c["declared_as"] for c in checks} == {"lb.example.com"}
    assert OC.unlocked_origins(declared, [r])[0]["state"] == "skipped"


def test_two_declarations_of_one_address_share_a_request_but_not_a_record():
    r, declared = host(), known(ORIGIN, "lb.example.com")
    net = Net({ORIGIN: resp(403)}, dns={"lb.example.com": {"ips": [ORIGIN]}})
    assert len(net.run([r], declared)) == 2 and net.fetched == [EDGE_IP, ORIGIN]
    assert OC.unlocked_origins(declared, [r]) == []


def test_host_with_nothing_to_check_is_untouched():
    r = host()
    before, net = json.dumps(r), Net()
    net.run([r])
    assert json.dumps(r) == before and net.fetched == []


def test_one_host_is_checked_sequentially_and_paced():
    active, peak, paced, lock = [0], [0], [], threading.Lock()
    net = Net()

    def fetch(*a, **kw):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        time.sleep(0.01)
        with lock:
            active[0] -= 1
        return net.fetch(*a, **kw)
    OC.run([host()], known(ORIGIN, ORIGIN2), fetch=fetch, resolve=net.resolve,
           egress_control=net.control, pace=paced.append)
    assert peak[0] == 1 and paced == [HOST] * 3


# --- one observation must not stand in for another -----------------------------

@pytest.mark.parametrize("answer, claim", [(resp(), "serves-site"), (resp(403), "refused")])
@pytest.mark.parametrize("order", [(8443, 443), (443, 8443)])
def test_egress_control_on_one_port_says_nothing_about_another(answer, claim, order):
    """The proxy takes over port 443 only."""
    net = Net({ORIGIN: answer})
    net.control = lambda host, port, timeout, version=4: port == 443
    checks = net.run([host()], known(*(f"{ORIGIN}:{p}" for p in order)))
    assert {c["port"]: c["state"] for c in checks} == {443: "unproven", 8443: claim}


@pytest.mark.parametrize("answer, claim", [(resp(), "serves-site"), (resp(403), "refused")])
@pytest.mark.parametrize("proxied", [4, 6])
def test_egress_control_in_one_family_says_nothing_about_the_other(answer, claim, proxied):
    net = Net({ORIGIN: answer, ORIGIN6: answer})
    net.control = lambda host, port, timeout, version=4: version == proxied
    found = states(net.run([host()], known(ORIGIN, ORIGIN6)))
    assert found == {ORIGIN: "unproven" if proxied == 4 else claim,
                     ORIGIN6: "unproven" if proxied == 6 else claim}


def test_a_slow_egress_control_holds_up_only_its_own_host():
    net = Net({ORIGIN: resp()})
    fast_done = threading.Event()

    def control(host, port, timeout, version=4):
        if host == "slow.example.com":
            # released only by the other host finishing its control
            assert fast_done.wait(5)
        else:
            fast_done.set()
        return False
    net.control = control
    hosts = [{**host(), "host": h} for h in ("slow.example.com", "fast.example.com")]
    # the fast host starts its control only once the slow one is inside its own
    real = net.fetch

    def fetch(h, *a, **kw):
        if h == "fast.example.com":
            time.sleep(0.2)
        return real(h, *a, **kw)
    net.fetch = fetch
    checks = net.run(hosts, [d for h in hosts for d in known(ORIGIN, host=h["host"])])
    assert [c["state"] for c in checks] == ["serves-site"] * 2


EDGE6 = "2606:4700::10"                               # inside a cloudflare range


@pytest.mark.parametrize("origin, edge", [
    ("2001:db8::50", "64:ff9b::6810:a"),     # the edge over NAT64 says nothing of native IPv6
    ("64:ff9b::cb00:7132", "104.16.0.10"),   # nor native IPv4 of the NAT64 gateway
])
def test_timeout_needs_a_reference_over_the_same_route(origin, edge):
    timeout = failed("connect", "timeout", address=origin)
    assert judge(timeout, ref={**REF, "address": edge})["state"] == "unproven"
    assert judge(timeout, ref={**REF, "address": origin})["state"] == "unreachable"


def test_ipv6_timeout_needs_a_reference_over_ipv6():
    timeout = failed("connect", "timeout", address=ORIGIN6)
    v = judge(timeout)
    assert v["state"] == "unproven" and "over IPv6" in v["reason"]
    assert judge(timeout, ref={**REF, "address": EDGE6})["state"] == "unreachable"
    assert judge(failed("connect", "refused", address=ORIGIN6))["state"] == "unreachable"
    assert judge(failed("connect", "timeout"), ref={**REF, "address": EDGE6})["state"] == "unproven"


@pytest.mark.parametrize("origins, reference", [
    ([ORIGIN6], EDGE6), ([ORIGIN], EDGE_IP), ([ORIGIN, ORIGIN6], EDGE_IP)])
def test_reference_uses_the_family_of_the_origins(origins, reference):
    net = Net({o: failed("connect", "timeout") for o in origins})
    r = host([EDGE_IP, EDGE6])
    checks = net.run([r], known(*origins))
    assert net.fetched == [reference, *origins]
    assert checks[0]["state"] == "unreachable"
    assert r["exposure"]["origin_reference"]["address"] == reference


def test_reference_stays_in_the_edge_range_whatever_the_family():
    net = Net({ORIGIN6: resp()})
    net.run([host([EDGE_IP, "2001:db8::99"])], known(ORIGIN6))
    assert net.fetched[0] == EDGE_IP


def test_edge_address_behind_nat64_is_still_the_edge():
    """A DNS64 resolver shows the edge's IPv4 address as 64:ff9b::<it>."""
    r = host([EDGE_IP, "64:ff9b::6810:b"])
    net = Net()
    assert net.run([r]) == [] and net.fetched == []
    assert states(net.run([host()], known("64:ff9b::6810:b"))) == {"64:ff9b::6810:b": "edge"}
    assert net.fetched == []


def test_reference_avoids_an_address_that_is_being_checked():
    """No address is in a published range here, so DNS order must not decide."""
    net = Net({ORIGIN: resp()})
    check, = net.run([host([ORIGIN, ORIGIN2], state="EDGE_UNVERIFIED")], known(ORIGIN))
    assert net.fetched == [ORIGIN2, ORIGIN] and check["state"] == "serves-site"


@pytest.mark.parametrize("target, wire", [
    ("www.example.com.", "www.example.com"), ("b\u00fccher.example.com", "xn--bcher-kva.example.com")])
def test_requests_and_the_certificate_check_use_the_name_on_the_wire(target, wire):
    asked, r = [], {**host(), "host": target}
    net = Net()

    def fetch(h, *a, **kw):
        asked.append(h)
        return {**resp(cert={**PUBLIC, "san": wire}, chain_verified=True), "address": a[1]}
    OC.run([r], known(ORIGIN, host=target), fetch=fetch, resolve=net.resolve,
           egress_control=net.control)
    check, = r["exposure"]["origin_checks"]
    assert asked == [wire, wire] and net.controls == [(wire, 443, 4)]
    assert "cert-verified" in check["identity"] and "same-leaf" in check["identity"]
    assert r["host"] == target


@pytest.mark.parametrize("error, missing", [(None, False), ("dns-timeout", True),
                                            ("dns-nonameserver", True)])
def test_a_half_answered_lookup_of_a_declared_name_is_recorded(error, missing):
    found = {"ips": [ORIGIN], **({"family_errors": {"AAAA": error}} if error else {})}
    r, declared = host(), known("lb.example.com")
    checks = Net({ORIGIN: resp(403)}, dns={"lb.example.com": found}).run([r], declared)
    assert checks[0]["state"] == "refused"
    assert [(c["address"], c["state"]) for c in checks[1:]] == ([(None, "skipped")] * missing)
    assert bool(OC.unlocked_origins(declared, [r])) is missing
    if missing:
        assert f"AAAA lookup failed: {error}" in checks[1]["reason"]


def test_a_half_answered_lookup_of_the_target_is_recorded_but_gates_nothing():
    r = host(resolved={"ips": [EDGE_IP], "family_errors": {"AAAA": "dns-timeout"}})
    declared = known(ORIGIN)
    checks = Net({ORIGIN: resp(403)}).run([r], declared)
    note = checks[1]
    assert (note["address"], note["source"], note["state"]) == (None, "rrset", "skipped")
    assert "may be missing" in note["reason"]
    assert OC.unlocked_origins(declared, [r]) == []


# --- failures never lose a declared origin ------------------------------------

def test_a2_exception_in_one_fetch_leaves_every_record():
    r, declared = host(), known(ORIGIN, ORIGIN2)
    checks = Net({ORIGIN: RuntimeError("x"), ORIGIN2: resp(403)}).run([r], declared)
    assert states(checks) == {ORIGIN: "unproven", ORIGIN2: "refused"}
    assert [u["address"] for u in OC.unlocked_origins(declared, [r])] == [ORIGIN]


@pytest.mark.parametrize("answer", [RuntimeError("x"), {}])
def test_a2_failed_reference_leaves_every_record(answer):
    r, declared = host(), known(ORIGIN, ORIGIN2)
    checks = Net({EDGE_IP: answer, ORIGIN: resp(403)}).run([r], declared)
    assert [c["state"] for c in checks] == ["unproven"] * 2
    assert r["exposure"]["origin_reference"]["problem"]


def test_a2_exception_for_one_host_does_not_affect_another():
    bad, good = host(), {**host(), "host": "api.example.com"}
    bad["attribution"] = ["not a dict"]
    declared = known(ORIGIN) + known(ORIGIN, host="api.example.com")
    Net({ORIGIN: resp(403)}).run([bad, good], declared)
    assert bad["exposure"]["origin_checks"][0]["state"] == "unproven"
    assert good["exposure"]["origin_checks"][0]["state"] == "refused"
    assert [u["origin"].host for u in OC.unlocked_origins(declared, [bad, good])] == [HOST]


@pytest.mark.parametrize("dns", [{}, {"lb.example.com": RuntimeError("x")}])
def test_a2_unresolvable_name_is_recorded_and_fails_the_gate(dns):
    r, declared = host(), known("lb.example.com")
    check, = Net(dns=dns).run([r], declared)
    assert (check["address"], check["state"]) == (None, "skipped")
    assert OC.unlocked_origins(declared, [r])


@pytest.mark.parametrize("results", [
    [], [{}], [None], [{**host(), "host": "other.example.com"}], [host()],
    [{**host(), "exposure": None}], [host(exposure={"origin_checks": "junk"})],
    [host(exposure={"origin_checks": [None, {"state": "refused"}]})],
    [host(exposure={"origin_checks": [        # right address, but only discovered
        {"source": "rrset", "address": ORIGIN, "port": 443, "state": "refused"}]})],
    [host(exposure={"origin_checks": [        # another port was the one refused
        {"source": "declared", "declared_as": ORIGIN, "port": 8443, "state": "refused"}]})]])
def test_a2_missing_record_is_an_unlocked_origin(results):
    unlocked, = OC.unlocked_origins(known(ORIGIN), results)
    assert unlocked["origin"].addr == ORIGIN and unlocked["state"] is None


def test_a2_gate_passes_only_when_every_address_is_settled():
    def recorded(*found):
        return [host(exposure={"origin_checks": [
            {"source": "declared", "declared_as": ORIGIN, "port": 443, "state": s}
            for s in found]})]
    assert OC.unlocked_origins(known(ORIGIN), recorded("refused", "unreachable")) == []
    for bad in ("serves-site", "unproven", "edge", "skipped", "nonsense"):
        assert OC.unlocked_origins(known(ORIGIN), recorded("refused", bad))


def test_a2_every_result_for_the_target_needs_its_own_record():
    """Two spellings of one target give two results; one record is not enough."""
    checked = host(exposure={"origin_checks": [
        {"source": "declared", "declared_as": ORIGIN, "port": 443, "state": "refused"}]})
    assert OC.unlocked_origins(known(ORIGIN), [checked]) == []
    assert OC.unlocked_origins(known(ORIGIN), [checked, host()])


def test_worst_state_order():
    order = ["serves-site", "unproven", "edge", "skipped", "unreachable", "refused"]
    for i, state in enumerate(order):
        assert OC.worst_state([{"state": s} for s in reversed(order[i:])]) == state
    assert OC.worst_state([]) is None


# --- declarations -------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    ("WWW.Example.com=203.0.113.50", (HOST, 443, ORIGIN, 443)),
    ("www.example.com:8443=203.0.113.50", (HOST, 8443, ORIGIN, 8443)),
    ("www.example.com=203.0.113.50:444", (HOST, 443, ORIGIN, 444)),
    ("www.example.com = [2001:DB8::50]:444", (HOST, 443, ORIGIN6, 444)),
    ("www.example.com=2001:db8::50", (HOST, 443, ORIGIN6, 443)),
    ("www.example.com=::ffff:203.0.113.50", (HOST, 443, ORIGIN, 443)),
    ("[2001:db8::1]:444=lb_1.example.com.", ("2001:db8::1", 444, "lb_1.example.com", 444)),
    ("127.0.0.1:9=localhost", ("127.0.0.1", 9, "localhost", 9)),
])
def test_parse_known_origin(text, want):
    assert OC.parse_known_origin(text) == want


@pytest.mark.parametrize("text", [
    "", "=", "www.example.com", "www.example.com=", "=203.0.113.50", "a=b=c",
    "www.example.com=203.0.113.50:0", "www.example.com=203.0.113.50:99999",
    "www.example.com=203.0.113.50:", "www.example.com:x=203.0.113.50",
    "www.example.com=https://203.0.113.50", "www.example.com=203.0.113.0/24",
    "www.example.com=127.1", "www.example.com=2130706433", "www.example.com=0x7f.0x1",
    "www.example.com=[2001:db8::1", "www.example.com=[203.0.113.50]",
    "www.example.com=[2001:db8::1]443", "www.example.com=fe80::1%eth0",
    "*.example.com=203.0.113.50", "www.example.com=a b", "www..example.com=203.0.113.50",
    "www.example.com=\x1b[31m\n203.0.113.50", "www.example.com=" + "a" * 5000,
])
def test_ac21_malformed_declaration_is_a_one_line_error(text):
    with pytest.raises(ValueError) as e:
        OC.parse_known_origin(text)
    message = str(e.value)
    assert message and message.isprintable() and len(message) < 200


def test_known_origins_file():
    text = ("\ufeff# origins\r\n\r\nwww.example.com 203.0.113.50  # main\r\n"
            "\tapi.example.com:8443\t[2001:db8::50]:444\n")
    assert OC.parse_known_origins(text) == [
        (3, (HOST, 443, ORIGIN, 443)), (4, ("api.example.com", 8443, ORIGIN6, 444))]
    assert OC.parse_known_origins("") == []


@pytest.mark.parametrize("line", ["www.example.com", "a b c", "www.example.com=203.0.113.50",
                                  "www.example.com 203.0.113.50:x", "\x00 \x1b[2J"])
def test_ac21_malformed_file_names_the_line(line):
    with pytest.raises(ValueError) as e:
        OC.parse_known_origins(f"# ok\n{line}\n")
    assert str(e.value).startswith("line 2: ") and str(e.value).isprintable()


def test_merge_drops_repeats_and_limits_a_host():
    sixteen = known(*(f"203.0.113.{i}" for i in range(1, 17)))
    assert OC.merge_known_origins(sixteen, sixteen) == sixteen
    with pytest.raises(ValueError, match="more than 16"):
        OC.merge_known_origins(sixteen, known("203.0.113.17"))


def test_declarations_match_targets_after_normalising():
    declared = known(ORIGIN) + known(ORIGIN, host="www.example.com:8443")
    assert OC.undeclared_targets(declared, [("WWW.example.com.", 443)]) == declared[1:]
    assert OC.undeclared_targets(declared, [(HOST, 443), (HOST, 8443)]) == []
