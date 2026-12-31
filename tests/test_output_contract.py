"""The pipeline-facing output contract.

The GitHub Action, the SARIF rule ids, and ``--fail-on`` all read a few enriched
fields by name and value: ``attribution.state``, ``attribution.vendor/score``,
``exposure.exposure`` and ``cert_health``. ``test_qa_gaps`` already pins the raw
``probe_one`` top-level keys; this guards the ENRICHED fields and their enum
domains end-to-end, on real output from the local TLS server, so a refactor can't
silently rename a field or emit a state outside the documented set and break
every consumer. See docs/output.md and AGENTS.md (states / exposure states).
"""
from __future__ import annotations

import json

import pytest

from w4f.scanner import probe_one
from w4f import exposure, attribution as ATT
from w4f.cli import _FAIL_ON_CHECKS, fail_on_hits
from w4f.report import sarif_doc

# The documented, consumer-visible domains. Kept here as literals on purpose: a
# code change that adds a state must update this contract (and the docs) too.
ATTRIBUTION_STATES = {"ATTRIBUTED", "AMBIGUOUS", "UNKNOWN", "INTERCEPTED", "ERROR"}
EXPOSURE_STATES = {"PROTECTED", "ORIGIN_EXPOSED", "EDGE_UNVERIFIED", "DIRECT", "UNKNOWN"}
CERT_HEALTH = {"expired", "expiring", "ok", None}


def test_module_constants_match_the_documented_contract():
    # the states the code can emit must equal the set consumers are told to expect
    emitted = {v for k, v in vars(ATT).items()
               if k.startswith("STATE_") and isinstance(v, str)}
    assert emitted == ATTRIBUTION_STATES, (
        "attribution states drifted from the documented contract; update "
        "ATTRIBUTION_STATES here AND docs/output.md + AGENTS.md")
    exp = {getattr(exposure, n) for n in
           ("PROTECTED", "ORIGIN_EXPOSED", "EDGE_UNVERIFIED", "DIRECT", "UNKNOWN")}
    assert exp == EXPOSURE_STATES


def _enriched(hostport):
    r = probe_one(hostport, "/", 2.0, do_http=True)
    exposure.annotate([r])          # adds exposure + cert_health in place
    return r


def _assert_consumer_contract(r):
    # attribution: the SARIF ruleId/level and the headline read these
    att = r.get("attribution")
    assert isinstance(att, dict)
    assert att.get("state") in ATTRIBUTION_STATES, att.get("state")
    for k in ("state", "vendor", "score", "basis", "role"):
        assert k in att, f"attribution.{k} missing"
    # exposure: --fail-on origin-exposed reads exposure.exposure
    exp = r.get("exposure")
    assert isinstance(exp, dict)
    assert exp.get("exposure") in EXPOSURE_STATES, exp.get("exposure")
    # cert_health: --fail-on cert-expired/expiring read this
    assert r.get("cert_health") in CERT_HEALTH, r.get("cert_health")
    # every --fail-on predicate must run on the enriched record without raising
    for name, pred in _FAIL_ON_CHECKS.items():
        pred(r)  # value doesn't matter; it must not KeyError/TypeError
    # the SARIF projection and the gate aggregator must accept it
    json.loads(sarif_doc([r]))
    fail_on_hits([r], list(_FAIL_ON_CHECKS))
    # the whole record round-trips as JSON (what --json writes)
    json.dumps(r)


def test_contract_on_a_live_local_probe(tls_server):
    srv = tls_server(status="HTTP/1.1 200 OK",
                     headers=["Server: nginx/1.24.0"], body=b"ok")
    _assert_consumer_contract(_enriched(f"127.0.0.1:{srv.port}"))


def test_contract_on_a_refused_host():
    # a connect-refused host still produces the full enriched contract (ERROR
    # state, UNKNOWN exposure) so a pipeline never hits a missing field
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]; s.close()
    r = _enriched(f"127.0.0.1:{port}")
    _assert_consumer_contract(r)
    assert r["attribution"]["state"] in ("ERROR", "UNKNOWN")


def test_contract_on_a_cookie_waf_host(tls_server):
    # a host that only reveals a vendor via a cookie must still satisfy the
    # contract (exercises a non-UNKNOWN attribution path through the pipeline)
    srv = tls_server(status="HTTP/1.1 200 OK",
                     headers=["Server: cloudflare", "CF-RAY: abc123",
                              "Set-Cookie: __cfduid=x; path=/"], body=b"ok")
    r = _enriched(f"127.0.0.1:{srv.port}")
    _assert_consumer_contract(r)
