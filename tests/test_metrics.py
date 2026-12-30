"""Prometheus/OpenMetrics output (--metrics)."""

from w4f import report


def _r(hostport, vendor="cloudflare", state="ATTRIBUTED", exposure="PROTECTED",
       verdict=None, error=None, mtls=False, inconsistent=False, origin_candidates=None):
    return {"hostport": hostport, "host": hostport.split(":")[0], "error": error,
            "verdict": verdict if verdict is not None else [{"vendor": vendor, "categories": ["netblock"]}],
            "attribution": {"state": state, "vendor": vendor, "role": "edge"},
            "exposure": {"exposure": exposure, "inconsistent": inconsistent,
                         "origin_candidates": origin_candidates or []},
            "tls": {"mtls": mtls, "cert": {}}}


def _parse(text):
    vals = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            key, _, v = line.rpartition(" ")
            vals[key] = int(v)
    return vals


def test_basic_counts_and_format():
    rs = [_r("a:443"), _r("b:443", vendor=None, state="UNKNOWN", exposure="DIRECT", verdict=[]),
          _r("c:443", vendor=None, state="ERROR", error="timeout", exposure="UNKNOWN", verdict=[])]
    m = _parse(report.metrics_doc(rs))
    assert m["w4f_hosts"] == 3
    assert m["w4f_errors"] == 1
    assert m['w4f_exposure{state="PROTECTED"}'] == 1
    assert m['w4f_exposure{state="DIRECT"}'] == 1
    assert m['w4f_edge{vendor="cloudflare"}'] == 1


def test_unknown_with_verdict_is_not_counted_as_an_edge():
    # state UNKNOWN but verdict non-empty (weak close call) must not be named an
    # edge — metrics must agree with fmt_rollup and the attribution model
    r = _r("a:443", vendor=None, state="UNKNOWN",
           verdict=[{"vendor": "vendor_a", "categories": ["headers"]}])
    out = report.metrics_doc([r])
    assert "w4f_edge{" not in out      # no edge named
    assert 'w4f_exposure{state="UNKNOWN"}' in out


def test_regressions_series_only_with_baseline():
    rs = [_r("a:443")]
    assert "w4f_regressions" not in report.metrics_doc(rs)
    assert "w4f_regressions 2" in report.metrics_doc(rs, regressions=2)


def test_exposure_and_origin_and_inconsistent_counts():
    rs = [_r("a:443", exposure="ORIGIN_EXPOSED", inconsistent=True,
             origin_candidates=[{"name": "x"}, {"name": "y"}])]
    m = _parse(report.metrics_doc(rs))
    assert m['w4f_exposure{state="ORIGIN_EXPOSED"}'] == 1
    assert m["w4f_inconsistent"] == 1
    assert m["w4f_origin_candidates"] == 2


def test_label_values_are_escaped():
    # a hostile vendor-like label must not break the exposition format
    rs = [_r("a:443", vendor='ev"il', verdict=[{"vendor": 'ev"il', "categories": ["headers"]}])]
    # origin_only would hide header-only; force a netblock so it counts as edge
    rs[0]["verdict"] = [{"vendor": 'ev"il', "categories": ["netblock"]}]
    out = report.metrics_doc(rs)
    assert 'vendor="ev\\"il"' in out


def test_valid_exposition_shape():
    out = report.metrics_doc([_r("a:443")])
    # every non-comment line is `name[{labels}] value`
    for line in out.splitlines():
        if line and not line.startswith("#"):
            assert line.rsplit(" ", 1)[1].lstrip("-").isdigit()
