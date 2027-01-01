"""The WAF lab's own logic: reading expectations and comparing results.

The lab itself needs Docker and runs in its own CI job; nothing here does."""

from __future__ import annotations

import importlib.util
import pathlib
import re

import pytest

LAB_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "waf_lab"
_spec = importlib.util.spec_from_file_location("waf_lab", LAB_DIR / "lab.py")
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)

REAL = (LAB_DIR / "expectations.txt").read_text()
NO = "HTTP/1.1 403 Forbidden"
FILTER = {"request_filter": {"ordinary": "HTTP/1.1 200 OK", "probe": NO}}
BLOCK = {"block": {"vendor": "bunkerweb", "status": NO}}


@pytest.mark.parametrize("result, text", [
    ({}, "none"), (FILTER, "filter:200->403"), (BLOCK, "block:bunkerweb:403"),
    ({"request_filter": {"ordinary": "redirect", "probe": NO}}, "filter:redirect->403"),
    ({**FILTER, **BLOCK}, "block:bunkerweb:403+filter:200->403")])
def test_finding(result, text):
    assert lab.finding(result) == text


@pytest.mark.parametrize("result, code, ok", [
    ({**FILTER, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 0, True),
    ({**FILTER, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 1, False),
    ({**FILTER, "exposure": {"exposure": "DIRECT"}}, 0, False),
    ({"exposure": {"exposure": "EDGE_UNVERIFIED"}}, 0, False),
    ({**BLOCK, "exposure": {"exposure": "EDGE_UNVERIFIED"}}, 0, False)])
def test_every_difference_fails(result, code, ok):
    case = lab.Case("crs-nginx", True, "filter:200->403", "EDGE_UNVERIFIED", "note")
    good, line = lab.compare(case, result, code)
    assert good is ok and ("wanted filter:200->403 EDGE_UNVERIFIED" in line) is not ok


def test_the_real_expectations_cover_every_server_both_ways():
    cases = lab.parse_expectations(REAL)
    assert len(cases) == 2 * len(lab.SERVERS)
    assert all(c.finding == "none" and c.exposure == "DIRECT" for c in cases if not c.verify)


@pytest.mark.parametrize("text", ["", REAL.replace("bunkerweb   verify ", "# "), REAL + REAL,
                                  REAL.replace("crs-nginx ", "nosuch "), REAL + "plain verify none"])
def test_broken_expectations_are_an_error(text):
    with pytest.raises(lab.LabError):
        lab.parse_expectations(text)


def test_images_are_pinned_and_configs_exist():
    for s in lab.SERVERS.values():
        assert re.fullmatch(r"[a-z/-]+:[\w.-]*\d[\w.-]*@sha256:[0-9a-f]{64}", s.image)
        assert s.config is None or (LAB_DIR / "servers" / s.config).is_file()
