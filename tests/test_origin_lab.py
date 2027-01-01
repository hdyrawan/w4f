"""The container lab's own logic: reading expectations and comparing results.

The lab itself needs Docker and runs in its own CI job; nothing here does."""

from __future__ import annotations

import importlib.util
import pathlib
import re

import pytest

from w4f import origincheck as OC

LAB_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "origin_lab"
_spec = importlib.util.spec_from_file_location("origin_lab", LAB_DIR / "lab.py")
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)

ADDRESSES = {"nginx": "203.0.113.1", "httpd": "203.0.113.2"}
TEXT = """
# a comment
[closed] origin-unlocked=0
nginx 8442 refused:client-certificate  mTLS
httpd 8452 refused:client-certificate|refused:connection-closed  either
nginx 8499 unreachable  closed port
"""


def result(address, port, state, basis=None):
    return {"address": address, "port": port, "state": state, "reason": "r",
            **({"refusal_basis": basis} if basis else {})}


GOOD = [result("203.0.113.1", 8442, "refused", "client-certificate"),
        result("203.0.113.2", 8452, "refused", "connection-closed"),
        result("203.0.113.1", 8499, "unreachable")]


def failures(checks):
    cases = lab.parse_expectations(TEXT)["closed"].cases
    return [line for ok, line in lab.compare(cases, checks, ADDRESSES) if not ok]


def test_expected_results_pass_in_any_order():
    assert failures(GOOD) == [] and failures(GOOD[::-1]) == []


@pytest.mark.parametrize("checks, says", [
    ([result("203.0.113.1", 8442, "serves-site"), *GOOD[1:]], "serves-site"),
    ([result("203.0.113.1", 8442, "refused", "http-status"), *GOOD[1:]], "refused:http-status"),
    ([result("203.0.113.1", 8442, "refused"), *GOOD[1:]], "wanted refused:client-certificate"),
    (GOOD[1:], "no result"),
    ([*GOOD, GOOD[0]], "refused:client-certificate, refused:client-certificate"),
    ([*GOOD, result("203.0.113.9", 443, "serves-site")], "unexpected result: 203.0.113.9:443"),
    ([*GOOD, result(None, 443, "skipped")], "unexpected result: None:443"),
    ([result("203.0.113.2", 8442, "refused", "client-certificate"), *GOOD[1:]], "unexpected"),
])
def test_every_kind_of_difference_fails(checks, says):
    assert says in "\n".join(failures(checks))


@pytest.mark.parametrize("text", [
    "", "nginx 8442 refused  before any group", "[a] g=0", "[a]\nnginx 1 refused  x",
    "[a] g=zero\nnginx 1 refused  x", "[a] g=0\niis 1 refused  x", "[a] g=0\nnginx 1 refused",
    "[a] g=0\nnginx 1 refused  x\nnginx 1 refused  x", "[a] g=0\nnginx 1 edge  x\n[a] g=0"])
def test_a_broken_expectations_file_is_an_error(text):
    with pytest.raises(lab.LabError):
        lab.parse_expectations(text)


def test_the_real_expectations_fit_what_w4f_accepts():
    groups = lab.parse_expectations((LAB_DIR / "expectations.txt").read_text())
    for g in groups.values():
        assert len(g.cases) <= OC.MAX_DECLARED_PER_HOST
        assert set(g.gates) == {"origin-unlocked", "origin-confirmed"}
        for state, basis in (a for c in g.cases for a in c.accepted):
            assert state in OC.STATE_ORDER
            assert (basis in OC._BASIS_TEXT) if state == "refused" else basis is None


def test_images_are_pinned_and_configs_exist():
    for s in lab.SERVERS.values():
        assert re.fullmatch(r"[a-z./-]+:[\w.-]*\d[\w.-]*@sha256:[0-9a-f]{64}", s.image)
        assert (LAB_DIR / "servers" / s.config).is_file()
    assert "@sha256:" in lab.RUNNER_IMAGE
