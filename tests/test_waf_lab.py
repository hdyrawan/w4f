"""The WAF lab's own logic: reading expectations and comparing results.

The lab itself needs Docker and runs in its own CI job; nothing here does."""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import re

import pytest

from w4f.exposure import VERIFY_OUTCOMES, VERIFY_WHY

LAB_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "waf_lab"
_spec = importlib.util.spec_from_file_location("waf_lab", LAB_DIR / "lab.py")
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)

REAL = (LAB_DIR / "expectations.txt").read_text()
NO = "HTTP/1.1 403 Forbidden"
FILTER = {"request_filter": {"ordinary": "HTTP/1.1 200 OK", "probe": NO}}
SEEN = {"verify": {"outcome": "request-filter", "probe": NO}}
BLOCK = {"block": {"vendor": "bunkerweb", "status": NO}}


@pytest.mark.parametrize("result, text", [
    ({}, "none"), (FILTER, "filter:200->403"), (BLOCK, "block:bunkerweb:403"),
    ({"request_filter": {"ordinary": "redirect", "probe": NO}}, "filter:redirect->403"),
    ({**FILTER, **BLOCK}, "block:bunkerweb:403+filter:200->403")])
def test_finding(result, text):
    assert lab.finding(result) == text


@pytest.mark.parametrize("result, code, ok", [
    ({**FILTER, **SEEN, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 0, True),
    ({**FILTER, **SEEN, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 1, False),
    ({**FILTER, **SEEN, "exposure": {"exposure": "DIRECT"}}, 0, False),
    ({**FILTER, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 0, False),
    ({**SEEN, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 0, False),
    ({**BLOCK, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 0, False)])
def test_every_difference_fails(result, code, ok):
    case = lab.Case("crs-nginx", True, "filter:200->403", "request-filter",
                    "EDGE_UNVERIFIED", "note")
    good, line = lab.compare(case, result, code)
    assert good is ok and ("wanted filter:200->403 request-filter EDGE_UNVERIFIED" in line) is not ok


def test_the_real_expectations_cover_every_site_both_ways():
    cases = lab.parse_expectations(REAL)
    assert len(cases) == 2 * len(lab.SITES)
    assert all(c.finding == "none" and c.outcome == "-" for c in cases if not c.verify)


@pytest.mark.parametrize("state, ok", [("DIRECT", True), ("EDGE_UNVERIFIED", True),
                                       ("PROTECTED", False), ("UNKNOWN", False)])
def test_an_expectation_can_allow_two_states(state, ok):
    case = lab.Case("anubis", False, "none", "-", "EDGE_UNVERIFIED|DIRECT", "note")
    assert lab.compare(case, {"exposure": {"exposure": state}}, 0)[0] is ok


@pytest.mark.parametrize("result, text", [
    ({}, "-"), (SEEN, "request-filter"),
    ({"verify": {"outcome": "inconclusive", "why": "closed"}}, "inconclusive:closed")])
def test_outcome(result, text):
    assert lab.outcome(result) == text


def test_every_expected_outcome_exists():
    for c in lab.parse_expectations(REAL):
        outcome, _, why = c.outcome.partition(":")
        assert c.outcome == "-" or (outcome in VERIFY_OUTCOMES and (not why or why in VERIFY_WHY))


def test_a_download_with_another_checksum_is_refused(tmp_path):
    f = tmp_path / "package"
    f.write_bytes(b"content")
    good = hashlib.sha256(b"content").hexdigest()
    assert lab.fetch(f.as_uri(), good) == b"content"
    with pytest.raises(lab.LabError, match="checksum"):
        lab.fetch(f.as_uri(), "0" * 64)
    with pytest.raises(lab.LabError, match="cannot download"):
        lab.fetch((tmp_path / "absent").as_uri(), good)


@pytest.mark.parametrize("text", ["", REAL.replace("bunkerweb   verify ", "# "), REAL + REAL,
                                  REAL.replace("crs-nginx ", "nosuch "), REAL + "plain verify none"])
def test_broken_expectations_are_an_error(text):
    with pytest.raises(lab.LabError):
        lab.parse_expectations(text)


def test_images_are_pinned_and_configs_exist():
    for s in lab.SERVERS.values():
        assert re.fullmatch(r"[a-z./-]+:[\w.-]*\d[\w.-]*@sha256:[0-9a-f]{64}", s.image)
        assert s.config is None or (LAB_DIR / "servers" / s.config).is_file()


def test_a_download_cut_short_is_a_lab_error(monkeypatch):
    import http.client
    import labkit                           # on the path since lab.py was loaded

    class Cut:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): raise http.client.IncompleteRead(b"x", 10)
    monkeypatch.setattr(labkit.urllib.request, "urlopen", lambda *a, **k: Cut())
    with pytest.raises(labkit.LabError, match="cannot download"):
        labkit.fetch("https://files.example/x", "0" * 64)
