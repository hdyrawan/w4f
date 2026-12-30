"""Compare two scans: what changed since a baseline.

Pure functions over two lists of result dicts (as written by ``--json``). No
I/O. Turns w4f from a point-in-time scan into continuous monitoring: run it on
a schedule, keep the last ``--json``, and surface when a host's protection
*changes* — a WAF disappears, a host becomes reachable around its edge, a
certificate or pin rotates. The exposure regressions are the signal that
matters; everything else is context.
"""

from __future__ import annotations

# Change severities, worst first. A regression is a host that lost protection.
REGRESSION = "regression"   # protection got weaker — the alert worth paging on
CHANGE = "change"           # the edge or identity changed, neither better nor worse
INFO = "info"               # a routine rotation (cert/SPKI)

_SEVERITY_ORDER = {REGRESSION: 0, CHANGE: 1, INFO: 2}

# Exposure states ordered from safest to most exposed, to tell a regression
# (moving toward exposed) from an improvement (moving back toward protected).
_EXPOSURE_RANK = {"PROTECTED": 0, "EDGE_UNVERIFIED": 1, "UNKNOWN": 2,
                  "DIRECT": 3, "ORIGIN_EXPOSED": 4}


def _att(r: dict) -> dict:
    return r.get("attribution") or {}


def _exposure(r: dict) -> str:
    return (r.get("exposure") or {}).get("exposure") or "UNKNOWN"


def _spki(r: dict) -> str | None:
    return ((r.get("tls") or {}).get("cert") or {}).get("spki_sha256")


def _host_changes(old: dict, new: dict) -> list[dict]:
    """The field-level changes between two scans of the same host."""
    out: list[dict] = []

    # Edge identity.
    o_vendor, n_vendor = _att(old).get("vendor"), _att(new).get("vendor")
    o_state, n_state = _att(old).get("state"), _att(new).get("state")
    if (o_vendor, o_state) != (n_vendor, n_state):
        out.append({"field": "edge", "severity": CHANGE,
                    "old": f"{o_state} {o_vendor or '-'}",
                    "new": f"{n_state} {n_vendor or '-'}"})

    # Exposure — the load-bearing signal. Moving toward "exposed" is a regression.
    o_exp, n_exp = _exposure(old), _exposure(new)
    if o_exp != n_exp:
        worse = _EXPOSURE_RANK.get(n_exp, 2) > _EXPOSURE_RANK.get(o_exp, 2)
        out.append({"field": "exposure", "severity": REGRESSION if worse else CHANGE,
                    "old": o_exp, "new": n_exp})

    # A host that newly became inconsistent, or newly leaked an origin candidate.
    o_inc = bool((old.get("exposure") or {}).get("inconsistent"))
    n_inc = bool((new.get("exposure") or {}).get("inconsistent"))
    if n_inc and not o_inc:
        out.append({"field": "inconsistent", "severity": REGRESSION,
                    "old": False, "new": True})
    o_oc = {c.get("name") for c in (old.get("exposure") or {}).get("origin_candidates") or []}
    n_oc = {c.get("name") for c in (new.get("exposure") or {}).get("origin_candidates") or []}
    for name in sorted(n_oc - o_oc):
        out.append({"field": "origin_candidate", "severity": REGRESSION,
                    "old": None, "new": name})

    # Newly demands / newly drops a client certificate.
    o_mtls, n_mtls = bool(old.get("mtls")), bool(new.get("mtls"))
    if o_mtls != n_mtls:
        out.append({"field": "mtls", "severity": CHANGE, "old": o_mtls, "new": n_mtls})

    # A host that started erroring (or recovered).
    if bool(old.get("error")) != bool(new.get("error")):
        out.append({"field": "error", "severity": CHANGE,
                    "old": old.get("error") or None, "new": new.get("error") or None})

    # Certificate rotation (pin change) — routine, but worth noting for pinners.
    o_spki, n_spki = _spki(old), _spki(new)
    if o_spki and n_spki and o_spki != n_spki:
        out.append({"field": "spki", "severity": INFO,
                    "old": o_spki[:16] + "…", "new": n_spki[:16] + "…"})

    out.sort(key=lambda c: _SEVERITY_ORDER.get(c["severity"], 9))
    return out


def diff_results(old: list[dict], new: list[dict]) -> dict:
    """Compare two result lists keyed by hostport.

    Returns ``{added, removed, changed, regressions}`` where ``changed`` is a
    list of ``{hostport, changes:[...]}`` and ``regressions`` is the count of
    hosts carrying at least one regression (the number worth alerting on).
    """
    o_by = {r.get("hostport"): r for r in old if r.get("hostport")}
    n_by = {r.get("hostport"): r for r in new if r.get("hostport")}
    added = sorted(set(n_by) - set(o_by))
    removed = sorted(set(o_by) - set(n_by))
    changed = []
    regressions = 0
    for hp in sorted(set(o_by) & set(n_by)):
        ch = _host_changes(o_by[hp], n_by[hp])
        if ch:
            changed.append({"hostport": hp, "changes": ch})
            if any(c["severity"] == REGRESSION for c in ch):
                regressions += 1
    return {"added": added, "removed": removed, "changed": changed,
            "regressions": regressions}


def has_regressions(d: dict) -> bool:
    return d.get("regressions", 0) > 0
