"""Baseline diff: detect protection regressions between two scans."""
import pytest

from w4f import diff


def _r(hostport, vendor="cloudflare", state="ATTRIBUTED", exposure="PROTECTED",
       spki="aaaa", inconsistent=False, origin_candidates=None, mtls=False, error=None):
    return {"hostport": hostport, "mtls": mtls, "error": error,
            "attribution": {"state": state, "vendor": vendor},
            "exposure": {"exposure": exposure, "inconsistent": inconsistent,
                         "origin_candidates": origin_candidates or []},
            "tls": {"cert": {"spki_sha256": spki}}}


def test_added_and_removed_hosts():
    old = [_r("a:443"), _r("b:443")]
    new = [_r("b:443"), _r("c:443")]
    d = diff.diff_results(old, new)
    assert d["added"] == ["c:443"] and d["removed"] == ["a:443"]


def test_exposure_regression_is_flagged():
    d = diff.diff_results([_r("a:443", exposure="PROTECTED")],
                          [_r("a:443", exposure="ORIGIN_EXPOSED")])
    ch = d["changed"][0]["changes"]
    assert d["regressions"] == 1
    assert any(c["field"] == "exposure" and c["severity"] == diff.REGRESSION for c in ch)


def test_exposure_improvement_is_a_change_not_a_regression():
    d = diff.diff_results([_r("a:443", exposure="ORIGIN_EXPOSED")],
                          [_r("a:443", exposure="PROTECTED")])
    assert d["regressions"] == 0
    assert d["changed"][0]["changes"][0]["severity"] == diff.CHANGE


def test_edge_vendor_change_is_a_change():
    d = diff.diff_results([_r("a:443", vendor="cloudflare")],
                          [_r("a:443", vendor="akamai")])
    assert d["regressions"] == 0
    assert d["changed"][0]["changes"][0]["field"] == "edge"


def test_new_origin_candidate_and_inconsistent_are_regressions():
    old = [_r("a:443")]
    new = [_r("a:443", inconsistent=True,
              origin_candidates=[{"name": "api.example.com", "ips": ["203.0.113.9"]}])]
    d = diff.diff_results(old, new)
    fields = {c["field"] for c in d["changed"][0]["changes"]}
    assert "origin_candidate" in fields and "inconsistent" in fields
    assert d["regressions"] == 1
    assert diff.has_regressions(d)


def test_cert_rotation_is_info_only():
    d = diff.diff_results([_r("a:443", spki="aaaa")], [_r("a:443", spki="bbbb")])
    assert d["regressions"] == 0
    assert d["changed"][0]["changes"][0] == {
        "field": "spki", "severity": diff.INFO, "old": "aaaa…", "new": "bbbb…"}


def test_mtls_and_error_transitions():
    d = diff.diff_results([_r("a:443")], [_r("a:443", mtls=True, error="timeout")])
    fields = {c["field"] for c in d["changed"][0]["changes"]}
    assert {"mtls", "error"} <= fields


def test_identical_scans_have_no_changes():
    d = diff.diff_results([_r("a:443")], [_r("a:443")])
    assert d == {"added": [], "removed": [], "changed": [], "regressions": 0,
                 "improved": 0}


def test_cli_exit_3_on_regression(tmp_path, monkeypatch):
    # end-to-end: a baseline file + a scan whose host regressed -> exit 3
    import json
    from w4f import cli, scanner
    baseline = tmp_path / "base.json"
    baseline.write_text(json.dumps([_r("www.example.com:443", exposure="PROTECTED")]))

    def fake_probe(hostport, *a, **k):
        return _r("www.example.com:443", exposure="ORIGIN_EXPOSED")
    monkeypatch.setattr(cli, "probe_one", fake_probe)
    rc = cli.main(["--target", "www.example.com", "--quiet",
                   "--baseline", str(baseline)])
    assert rc == 3


def test_becoming_unreachable_is_not_a_protection_regression():
    # scanner couldn't reach the host (error) -> the exposure change is not a
    # page-worthy regression; the error field carries the signal
    old = [_r("a:443", exposure="PROTECTED")]
    new = [_r("a:443", exposure="UNKNOWN", error="connect failed: timed out")]
    d = diff.diff_results(old, new)
    assert d["regressions"] == 0
    sev = {c["field"]: c["severity"] for c in d["changed"][0]["changes"]}
    assert sev["exposure"] == diff.CHANGE and sev["error"] == diff.CHANGE


def test_protected_to_unverified_is_a_change_not_a_regression():
    d = diff.diff_results([_r("a:443", exposure="PROTECTED")],
                          [_r("a:443", exposure="EDGE_UNVERIFIED")])
    assert d["regressions"] == 0
    assert d["changed"][0]["changes"][0]["severity"] == diff.CHANGE


def test_protected_to_direct_without_error_is_still_a_regression():
    d = diff.diff_results([_r("a:443", exposure="PROTECTED")],
                          [_r("a:443", vendor=None, state="UNKNOWN", exposure="DIRECT")])
    assert d["regressions"] == 1


def test_malformed_baseline_does_not_raise():
    # a list of strings (e.g. a target-json file picked by mistake) must not crash
    good = [_r("a:443")]
    d = diff.diff_results(["a.example.com", "b.example.com", None], good)
    assert d["added"] == ["a:443"] and d["removed"] == [] and d["regressions"] == 0
    # a non-dict origin_candidate element must not crash either
    bad = [{"hostport": "a:443", "exposure": {"origin_candidates": ["oops", {"name": "x"}]}}]
    diff.diff_results([_r("a:443")], bad)  # no raise


def test_none_named_origin_candidate_does_not_crash_diff():
    # a malformed/old baseline can carry an origin candidate with name=None;
    # mixed with a real name it must not crash sorted() in the regression gate
    old = [{"host": "h.example.com", "hostport": "h.example.com:443",
            "exposure": {"exposure": "PROTECTED", "origin_candidates": []}}]
    new = [{"host": "h.example.com", "hostport": "h.example.com:443",
            "exposure": {"exposure": "PROTECTED",
                         "origin_candidates": [{"name": "leak.example.com"},
                                               {"name": None}]}}]
    d = diff.diff_results(old, new)     # must not raise
    # the real named leak is still reported as a regression; the None is dropped
    assert d["regressions"] == 1
    ch = d["changed"][0]["changes"]
    assert any(c["field"] == "origin_candidate" and c["new"] == "leak.example.com"
               for c in ch)
    assert all(c["new"] is not None for c in ch if c["field"] == "origin_candidate")


def test_hostname_case_difference_is_the_same_host():
    # a hostname is case-insensitive; a re-cased target list between runs must
    # not hide a regression as removed+added (a missed regression is the
    # dangerous direction for a monitoring gate)
    old = [_r("D.Example.com:443", exposure="PROTECTED")]
    new = [_r("d.example.com:443", exposure="ORIGIN_EXPOSED")]
    d = diff.diff_results(old, new)
    assert d["added"] == [] and d["removed"] == []
    assert d["regressions"] == 1
    assert d["changed"][0]["hostport"] == "d.example.com:443"   # real, not lowered key


def test_diff_results_total_on_malformed_but_list_baseline():
    # A CI gate must fail CLOSED: a baseline that is a JSON list of dicts but
    # whose fields are the wrong shape (non-string hostport, or a sub-object that
    # is a string instead of a dict) must NOT crash diff_results with a traceback
    # (exit 1, read by CI as "a host errored") — the diff stays total.
    good = [{"hostport": "a:443", "exposure": {"exposure": "PROTECTED"}}]
    malformed = [
        [{"hostport": 12345, "exposure": {"exposure": "PROTECTED"}}],
        [{"hostport": "a:443", "exposure": "PROTECTED"}],      # exposure not a dict
        [{"hostport": "a:443", "attribution": "x"}],           # attribution not a dict
        [{"hostport": "a:443", "tls": "TLSv1.3"}],             # tls not a dict
        [{"hostport": "a:443", "exposure": {"exposure": "PROTECTED"},
          "attribution": ["not", "a", "dict"]}],
    ]
    for bad in malformed:
        assert isinstance(diff.diff_results(bad, good), dict)
        assert isinstance(diff.diff_results(good, bad), dict)


def test_exposure_improvement_is_counted_and_tagged_for_validation():
    # DIRECT -> PROTECTED is a move to a MORE-protected state: not a regression
    # (severity stays CHANGE, so CI exit codes are unaffected), but it IS the
    # review list when validating a calibration change — tagged `improved` and
    # counted in `improved`, never in `regressions`.
    d = diff.diff_results([_r("a:443", exposure="DIRECT")],
                          [_r("a:443", exposure="PROTECTED")])
    assert d["regressions"] == 0
    assert d["improved"] == 1
    exp = next(c for c in d["changed"][0]["changes"] if c["field"] == "exposure")
    assert exp["severity"] == diff.CHANGE
    assert exp["direction"] == "improved"


def test_exposure_regression_direction_is_regressed_not_improved():
    d = diff.diff_results([_r("a:443", exposure="PROTECTED")],
                          [_r("a:443", exposure="ORIGIN_EXPOSED")])
    assert d["improved"] == 0
    exp = next(c for c in d["changed"][0]["changes"] if c["field"] == "exposure")
    assert exp["direction"] == "regressed"


def test_exposure_to_unknown_is_lateral_not_improved():
    # PROTECTED -> EDGE_UNVERIFIED is "less certain", not "more protected":
    # lateral, so it is neither a regression nor an improvement to verify.
    d = diff.diff_results([_r("a:443", exposure="PROTECTED")],
                          [_r("a:443", exposure="EDGE_UNVERIFIED")])
    assert d["regressions"] == 0 and d["improved"] == 0
    exp = next(c for c in d["changed"][0]["changes"] if c["field"] == "exposure")
    assert exp["direction"] == "lateral"


# "improved" is a move to the demonstrably-PROTECTED state ONLY. A move from an
# exposed state to an UNCERTAIN one (UNKNOWN / EDGE_UNVERIFIED) is a certainty
# gain, not a protection gain — it must be lateral, never counted as improved,
# or a validator would misread a merely-less-certain host as genuinely safer.
@pytest.mark.parametrize("new_exp", ["UNKNOWN", "EDGE_UNVERIFIED"])
def test_exposed_to_uncertain_is_lateral_not_improved(new_exp):
    d = diff.diff_results([_r("a:443", exposure="DIRECT")],
                          [_r("a:443", exposure=new_exp)])
    assert d["regressions"] == 0 and d["improved"] == 0
    exp = next(c for c in d["changed"][0]["changes"] if c["field"] == "exposure")
    assert exp["direction"] == "lateral"


@pytest.mark.parametrize("old_exp", ["DIRECT", "ORIGIN_EXPOSED",
                                     "UNKNOWN", "EDGE_UNVERIFIED"])
def test_any_move_to_protected_is_improved(old_exp):
    d = diff.diff_results([_r("a:443", exposure=old_exp)],
                          [_r("a:443", exposure="PROTECTED")])
    assert d["improved"] == 1 and d["regressions"] == 0
    exp = next(c for c in d["changed"][0]["changes"] if c["field"] == "exposure")
    assert exp["direction"] == "improved"


def test_regression_dominates_improved_no_double_count():
    # a host that improves exposure (DIRECT -> PROTECTED) AND leaks an origin
    # candidate (a regression) is counted as a regression, never also improved.
    d = diff.diff_results(
        [_r("a:443", exposure="DIRECT")],
        [_r("a:443", exposure="PROTECTED",
            origin_candidates=[{"name": "origin.example"}])])
    assert d["regressions"] == 1
    assert d["improved"] == 0


def test_fmt_diff_surfaces_improved_count_and_marker():
    from w4f.report import fmt_diff
    d = diff.diff_results([_r("a:443", exposure="DIRECT")],
                          [_r("a:443", exposure="PROTECTED")])
    out = fmt_diff(d)
    assert "1 improved (verify)" in out
    assert "improved — verify" in out
