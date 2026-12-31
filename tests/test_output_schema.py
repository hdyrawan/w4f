"""docs/w4f.schema.json is the published contract for `w4f --json` output.

Two things must hold or the schema is a liability: it must stay in SYNC with the
states the code actually emits (an out-of-date enum would reject valid output),
and real pipeline output must VALIDATE against it. Both are checked here without
requiring the optional ``jsonschema`` library — full validation runs as a bonus
when it is installed. Pairs with test_output_contract (which guards the code
side) and docs/output.md 'Stable fields'.
"""
from __future__ import annotations

import json
import os
import socket

import pytest

from w4f import attribution as ATT, exposure
from w4f.scanner import probe_one, fingerprint
from w4f.attribution import attribute

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "docs", "w4f.schema.json")


def _schema():
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        return json.load(f)


def test_schema_is_valid_json_and_shaped():
    s = _schema()
    assert s["type"] == "array"
    host = s["$defs"]["host"]
    assert set(host["required"]) >= {"host", "hostport", "port", "error",
                                     "attribution", "exposure", "verdict"}


def test_schema_enums_match_the_code_constants():
    # the drift guard: if the code gains a state, this fails until the schema
    # (the published contract) is updated to match
    s = _schema()
    state_enum = set(s["$defs"]["attribution"]["properties"]["state"]["enum"])
    code_states = {v for k, v in vars(ATT).items()
                   if k.startswith("STATE_") and isinstance(v, str)}
    assert state_enum == code_states, (state_enum, code_states)

    exp_enum = set(s["$defs"]["exposure"]["properties"]["exposure"]["enum"])
    code_exp = {getattr(exposure, n) for n in
                ("PROTECTED", "ORIGIN_EXPOSED", "EDGE_UNVERIFIED", "DIRECT", "UNKNOWN")}
    assert exp_enum == code_exp, (exp_enum, code_exp)

    # cert_health is the one small closed enum (cert_health() returns exactly these)
    ch_enum = set(s["$defs"]["host"]["properties"]["cert_health"]["enum"])
    assert ch_enum == {"expired", "expiring", "ok"}

    # error_class must NOT be enum-constrained (its taxonomy has fallbacks/grows)
    assert "enum" not in s["$defs"]["host"]["properties"]["error_class"]


def _enrich(result):
    result["verdict"] = fingerprint(result)
    result["attribution"] = attribute(result)
    exposure.annotate([result])
    return result


def _base(**kw):
    return {"host": "h.example.com", "hostport": "h.example.com:443", "port": 443,
            "ips": kw.get("ips", []), "cname": [], "ptr": [], "cert": {}, "error": None,
            "tls": {"tls_version": "TLSv1.3", "mtls": False, "cert": {},
                    "http": {"status": "HTTP/1.1 200 OK",
                             "headers": kw.get("headers", {}), "set-cookie-list": []}}}


def _scenarios():
    scen = []
    # a real errored host (carries error + error_class)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    er = probe_one(f"127.0.0.1:{p}", "/", 2.0, do_http=True); exposure.annotate([er])
    scen.append(er)
    scen.append(_enrich(_base(ips=["104.18.0.10"], headers={"server": "cloudflare", "cf-ray": "x"})))
    scen.append(_enrich(_base(ips=["203.0.113.9"], headers={"server": "cloudflare"})))  # header-only
    scen.append(_enrich(_base(headers={"x-amz-cf-id": "c", "x-served-by": "cache"})))   # ambiguous
    scen.append(_enrich(_base(ips=["3.168.0.66"],
                              headers={"x-amz-cf-id": "c",
                                       "via": "1.1 d.cloudfront.net (CloudFront)",
                                       "x-amz-apigw-id": "a"})))                          # apigw layer
    return scen


def _manual_check(rec, schema):
    # dependency-free structural conformance for the stable contract
    host = schema["$defs"]["host"]
    for k in host["required"]:
        assert k in rec, f"missing required {k}"
    att = rec["attribution"]
    assert att["state"] in schema["$defs"]["attribution"]["properties"]["state"]["enum"]
    assert rec["exposure"]["exposure"] in \
        schema["$defs"]["exposure"]["properties"]["exposure"]["enum"]
    ch = rec.get("cert_health")
    assert ch is None or ch in host["properties"]["cert_health"]["enum"]


def test_real_output_conforms_dependency_free():
    schema = _schema()
    for rec in _scenarios():
        _manual_check(rec, schema)
        json.dumps(rec)  # must serialize (what --json writes)


def test_real_output_validates_with_jsonschema_when_available():
    jsonschema = pytest.importorskip("jsonschema")
    schema = _schema()
    jsonschema.validate(_scenarios(), schema)  # the array, as --json writes it
    # and the schema has teeth: a bad state is rejected
    bad = _scenarios()[1]
    bad = json.loads(json.dumps(bad)); bad["attribution"]["state"] = "BOGUS"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate([bad], schema)
