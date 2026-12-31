"""The passive HTTP/2 SETTINGS fingerprint as an attribution signal kind.

w4f already captures the server's h2 SETTINGS fingerprint for free during the
handshake (result['tls']['http2']['fingerprint']). This wires it into the
matcher as a new `http2` signal kind — a corroborator/tie-breaker that never
outweighs hard evidence. No REAL vendor ships an `http2` rule yet (the per-vendor
table + final weight need a live diverse sweep to calibrate — AGENTS.md traps
#10/#12), so these tests use a SYNTHETIC vendor to exercise the plumbing in
isolation and prove it is inert until a signature opts in.
"""

from __future__ import annotations

import pytest

from w4f import vendors as _vendors
from w4f.scanner import CONF_WEIGHTS, fingerprint
from w4f.signatures import SignatureError, _validate_vendor


def _result(fp: str | None):
    r = {
        "ips": ["203.0.113.9"], "cname": [], "ptr": [], "cert": {},
        "tls": {"http": {"status": "HTTP/2 200 OK", "headers": {}, "set-cookie-list": []}},
    }
    if fp is not None:
        r["tls"]["http2"] = {"fingerprint": fp, "settings": {}, "frame_order": []}
    return r


@pytest.fixture
def synthetic_h2_vendor(monkeypatch):
    """Inject a throwaway vendor whose only signal is an http2 fingerprint."""
    patched = dict(_vendors.VENDORS)
    patched["_synthetic_h2"] = {
        "http2": r"^1:4096,3:100\|",
        "deployment": "cloud",
    }
    monkeypatch.setattr(_vendors, "VENDORS", patched)
    return "_synthetic_h2"


class TestSchema:
    def test_http2_regex_accepted(self):
        _validate_vendor({"name": "v", "http2": r"^1:4096,3:100\|"})

    def test_bad_http2_regex_rejected(self):
        with pytest.raises(SignatureError, match="bad regex"):
            _validate_vendor({"name": "v", "http2": r"("})

    def test_http2_weight_override_accepted(self):
        _validate_vendor({"name": "v", "http2": r"x", "weights": {"http2": 9}})


class TestMatching:
    def test_matches_on_fingerprint(self, synthetic_h2_vendor):
        matches = {m["vendor"]: m for m in fingerprint(_result("1:4096,3:100|5|4-8"))}
        assert synthetic_h2_vendor in matches
        m = matches[synthetic_h2_vendor]
        assert "http2" in m["categories"]
        assert m["confidence"] == CONF_WEIGHTS["http2"]

    def test_no_match_on_different_fingerprint(self, synthetic_h2_vendor):
        matches = {m["vendor"] for m in fingerprint(_result("2:0,4:65535|0|4"))}
        assert synthetic_h2_vendor not in matches

    def test_inert_when_http2_absent(self, synthetic_h2_vendor):
        # a host that negotiated http/1.1 (no h2 observation) never fires the rule
        assert synthetic_h2_vendor not in {m["vendor"] for m in fingerprint(_result(None))}

    def test_http2_is_a_weak_basis(self, synthetic_h2_vendor):
        # a stack fingerprint is spoofable/shared — it must count as weak evidence,
        # never as hard attribution (HARD_CATEGORIES excludes it)
        from w4f.attribution import is_weak
        assert is_weak(["http2"]) is True


class TestRobustness:
    # every malformed h2 observation must degrade to "no h2 signal" (never raise,
    # never fire the rule) — "never raise on a probe". Covers the non-dict tls.http2
    # shapes AND a dict whose 'fingerprint' is not a usable string.
    @pytest.mark.parametrize("obs", [
        {"settings": {}},            # dict, no 'fingerprint' key
        {"fingerprint": None},       # None fingerprint
        {"fingerprint": 1234},       # non-string fingerprint
        {"fingerprint": ["x"]},      # list fingerprint
        {"fingerprint": 0},          # falsy non-string
        None, "garbage", ["x"], 42,  # non-dict tls.http2
    ])
    def test_malformed_http2_observation_does_not_crash(self, synthetic_h2_vendor, obs):
        r = _result(None)
        r["tls"]["http2"] = obs
        names = {m["vendor"] for m in fingerprint(r)}   # must not raise
        assert synthetic_h2_vendor not in names          # and must not fire the rule


def test_no_real_vendor_ships_http2_yet():
    # Guard the staging contract: the plumbing is live but the per-vendor table is
    # intentionally empty until a live-sweep calibration lands. If this starts
    # failing, real http2 signatures were added — confirm they were validated
    # against a live diverse sweep (traps #10/#12) and update/remove this test.
    with_http2 = [n for n, r in _vendors.VENDORS.items() if r.get("http2")]
    assert with_http2 == [], f"unexpected http2 signatures (needs live calibration): {with_http2}"
