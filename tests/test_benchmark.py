"""The accuracy benchmark doubles as a regression gate: the tool is expected to
pass its own labelled corpus, and a drop here means a signature or attribution
change broke something. It is NOT a field-accuracy claim."""

import importlib.util
import pathlib

import pytest

_bench_path = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "benchmark.py"
_spec = importlib.util.spec_from_file_location("w4f_benchmark", _bench_path)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


@pytest.fixture(scope="module")
def metrics():
    return bench.evaluate(bench.load_corpus())


def test_corpus_is_not_trivial(metrics):
    assert metrics["cases"] >= 40


def test_no_false_positives(metrics):
    # naming a vendor when the label says none is the cardinal sin
    assert metrics["false_positive_rate"] == 0.0


def test_attribution_does_not_regress(metrics):
    assert metrics["vendor_accuracy"] == 1.0
    assert metrics["state_accuracy"] >= 0.95
    assert metrics["exposure_accuracy"] == 1.0


def test_calibration_is_monotonic(metrics):
    # a higher confidence band must never be LESS correct than a lower one
    cal = metrics["calibration"]
    rates = [cal[b]["rate"] for b in ("HIGH", "MEDIUM", "LOW") if b in cal]
    assert rates == sorted(rates, reverse=True)
