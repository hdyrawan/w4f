#!/usr/bin/env python3
"""Reproducible accuracy & calibration benchmark for w4f.

Runs the real pipeline (fingerprint -> attribute -> exposure) over a labelled
corpus of synthetic cases and reports attribution accuracy, per-vendor
precision/recall, calibration (does a higher confidence band mean a higher
chance of being right?), the false-positive rate (naming a vendor when none
should be named), and exposure accuracy.

It is a regression and calibration harness on a labelled set, NOT an
internet-scale accuracy claim — the honest thing w4f can actually stand behind,
and something no comparable tool publishes. The corpus is meant to grow.

    python scripts/benchmark.py            # human-readable report
    python scripts/benchmark.py --json     # machine-readable metrics
"""
from __future__ import annotations

import glob
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from w4f.attribution import attribute          # noqa: E402
from w4f.exposure import assess                 # noqa: E402
from w4f.scanner import detect_interception, fingerprint  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_corpus() -> list[dict]:
    cases = []
    cp = ROOT / "tests" / "fixtures" / "benchmark" / "corpus.jsonl"
    for line in cp.read_text().splitlines():
        if line.strip():
            cases.append(json.loads(line))
    # reuse the attribution fixtures (already labelled observations)
    for f in glob.glob(str(ROOT / "tests" / "fixtures" / "attribution" / "*.json")):
        d = json.loads(pathlib.Path(f).read_text())
        if "observations" in d and "expected" in d:
            cases.append({"observations": d["observations"], "expect": d["expected"]})
    return cases


def run(case: dict) -> dict:
    r = dict(case["observations"])
    # Mirror probe_one's pipeline: a cert re-signed by an inspection CA on the
    # scanner's path is detected here, so attribute() can report INTERCEPTED.
    # Without this the harness skips that step and scores such a case UNKNOWN.
    intercept = detect_interception(r.get("cert") or {})
    if intercept:
        r["interception"] = intercept
    r["verdict"] = fingerprint(r)
    r["attribution"] = attribute(r)
    r["exposure"] = assess(r)
    # optional: resolve SAN siblings from a fixture map (never the network)
    sibs = case.get("siblings")
    if sibs:
        from w4f.exposure import find_origin_candidates
        find_origin_candidates([r], lambda n: sibs.get(n, {"ips": [], "ptr": []}))
    return r


def evaluate(cases: list[dict]) -> dict:
    n = len(cases)
    state_ok = vendor_ok = vendor_total = 0
    fp = 0                       # named a vendor when expected vendor is None
    tp_by: dict[str, int] = {}   # per-vendor true positives
    pred_by: dict[str, int] = {}
    gold_by: dict[str, int] = {}
    band_correct: dict[str, int] = {}
    band_total: dict[str, int] = {}
    exp_ok = exp_total = 0

    for c in cases:
        exp = c["expect"]
        r = run(c)
        att = r["attribution"]
        if att.get("state") == exp.get("state"):
            state_ok += 1
        gold = exp.get("vendor")
        pred = att.get("vendor") if att.get("state") == "ATTRIBUTED" else None
        if gold is not None:
            vendor_total += 1
            gold_by[gold] = gold_by.get(gold, 0) + 1
            if pred == gold:
                vendor_ok += 1
                tp_by[gold] = tp_by.get(gold, 0) + 1
        elif "vendor" in exp and pred is not None:
            fp += 1              # expected no vendor, but we named one
        if pred is not None:
            pred_by[pred] = pred_by.get(pred, 0) + 1
            band = att.get("confidence")
            if band:
                band_total[band] = band_total.get(band, 0) + 1
                if pred == gold:
                    band_correct[band] = band_correct.get(band, 0) + 1
        if "exposure" in exp:
            exp_total += 1
            if r["exposure"]["exposure"] == exp["exposure"]:
                exp_ok += 1
        if "origin_candidates" in exp:
            exp_total += 1
            got = sorted(c["name"] for c in r["exposure"].get("origin_candidates") or [])
            if got == sorted(exp["origin_candidates"]):
                exp_ok += 1

    vendors = sorted(set(gold_by) | set(pred_by))
    per_vendor = {}
    for v in vendors:
        tp = tp_by.get(v, 0)
        prec = tp / pred_by[v] if pred_by.get(v) else None
        rec = tp / gold_by[v] if gold_by.get(v) else None
        per_vendor[v] = {"precision": prec, "recall": rec,
                         "support": gold_by.get(v, 0)}
    recalls = [m["recall"] for m in per_vendor.values() if m["recall"] is not None]
    precisions = [m["precision"] for m in per_vendor.values() if m["precision"] is not None]
    return {
        "cases": n,
        "state_accuracy": state_ok / n,
        "vendor_accuracy": vendor_ok / vendor_total if vendor_total else None,
        "false_positive_rate": fp / n,
        "macro_recall": sum(recalls) / len(recalls) if recalls else None,
        "macro_precision": sum(precisions) / len(precisions) if precisions else None,
        "exposure_accuracy": exp_ok / exp_total if exp_total else None,
        "calibration": {b: {"correct": band_correct.get(b, 0), "total": band_total[b],
                            "rate": band_correct.get(b, 0) / band_total[b]}
                        for b in band_total},
        "per_vendor": per_vendor,
    }


def _pct(x):
    return "   -  " if x is None else f"{x*100:5.1f}%"


def report(m: dict) -> str:
    out = [f"w4f accuracy benchmark — {m['cases']} labelled cases", "=" * 46,
           f"state accuracy       {_pct(m['state_accuracy'])}",
           f"vendor accuracy      {_pct(m['vendor_accuracy'])}",
           f"macro precision      {_pct(m['macro_precision'])}",
           f"macro recall         {_pct(m['macro_recall'])}",
           f"exposure accuracy    {_pct(m['exposure_accuracy'])}",
           f"false-positive rate  {_pct(m['false_positive_rate'])}  (naming a vendor when none applies)",
           "", "calibration (a higher band should mean a higher correct rate):"]
    for band in ("HIGH", "MEDIUM", "LOW"):
        c = m["calibration"].get(band)
        if c:
            out.append(f"  {band:<7}{_pct(c['rate'])}  ({c['correct']}/{c['total']})")
    return "\n".join(out)


def main(argv):
    m = evaluate(load_corpus())
    if "--json" in argv:
        print(json.dumps(m, indent=2))
    else:
        print(report(m))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
