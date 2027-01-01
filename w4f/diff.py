"""Compare two scans: what changed since a baseline.

Pure functions over two lists of result dicts (as written by ``--json``). No
I/O. Turns w4f from a point-in-time scan into continuous monitoring: run it on
a schedule, keep the last ``--json``, and surface when a host's protection
*changes* — a WAF disappears, a host becomes reachable around its edge, a
certificate or pin rotates. The exposure regressions are the signal that
matters; everything else is context.
"""

from __future__ import annotations

from w4f import origincheck as OC
from w4f.exposure import filter_is_all_we_know

# Change severities, worst first. A regression is a host that lost protection.
REGRESSION = "regression"   # protection got weaker — the alert worth paging on
CHANGE = "change"           # the edge or identity changed, neither better nor worse
INFO = "info"               # a routine rotation (cert/SPKI)

_SEVERITY_ORDER = {REGRESSION: 0, CHANGE: 1, INFO: 2}

# Exposure states ordered from safest to most exposed, to tell a regression
# (moving toward exposed) from an improvement (moving back toward protected).
_EXPOSURE_RANK = {"PROTECTED": 0, "EDGE_UNVERIFIED": 1, "UNKNOWN": 2,
                  "DIRECT": 3, "ORIGIN_EXPOSED": 4}

# A regression is only a move to a state that is demonstrably LESS protected —
# the origin is reachable around the edge, or no edge is in the path. UNKNOWN
# (the scanner couldn't tell — no IP, an error, interception) and EDGE_UNVERIFIED
# (the edge is named but its IP can't be confirmed) are "less certain", not
# "less protected", so they are reported as a change, never a page-worthy
# regression — matching the exposure engine's "never a false accusation" rule.
_EXPOSED_STATES = frozenset({"DIRECT", "ORIGIN_EXPOSED"})


def _only_filter(r: dict) -> bool:
    """Does nothing but an unnamed --verify filter keep this host from DIRECT?"""
    try:
        return _exposure(r) == "EDGE_UNVERIFIED" and filter_is_all_we_know(r)
    except Exception:           # a damaged baseline must not stop the comparison
        return False


def _att(r: dict) -> dict:
    x = r.get("attribution")
    return x if isinstance(x, dict) else {}


def _exp_dict(r: dict) -> dict:
    x = r.get("exposure")
    return x if isinstance(x, dict) else {}


def _exposure(r: dict) -> str:
    return _exp_dict(r).get("exposure") or "UNKNOWN"


def _spki(r: dict) -> str | None:
    tls = r.get("tls")
    cert = tls.get("cert") if isinstance(tls, dict) else None
    return cert.get("spki_sha256") if isinstance(cert, dict) else None


def _origin_states(r: dict) -> dict[str, str]:
    """{address:port -> worst recorded state}. Skips anything malformed, since a
    baseline is a file from anywhere."""
    out: dict[str, str] = {}
    checks = _exp_dict(r).get("origin_checks")
    for c in checks if isinstance(checks, list) else []:
        if not isinstance(c, dict) or c.get("state") not in OC.STATE_ORDER:
            continue
        name = str(c.get("address") or c.get("declared_as") or c.get("name") or "?")
        key = (f"[{name}]" if ":" in name else name) + f":{c.get('port')}"
        out[key] = min(out.get(key, c["state"]), c["state"], key=OC.STATE_ORDER.index)
    return out


def _origin_changes(old: dict, new: dict) -> list[dict]:
    """Changes worth reporting per checked address. ``None`` is "not checked"."""
    before, after = _origin_states(old), _origin_states(new)
    out = []
    for key in sorted(set(before) | set(after)):
        o, n = before.get(key), after.get(key)
        if n == OC.SERVES_SITE and o != n:
            severity = REGRESSION
        elif (o in OC.SETTLED and n not in OC.SETTLED) or (o == OC.SERVES_SITE and n != o):
            severity = CHANGE               # a proof was lost, or an exposure closed
        else:
            continue
        out.append({"field": "origin_check", "severity": severity,
                    "address": key, "old": o, "new": n})
    return out


def _exposure_was_closed(old: dict, new: dict) -> bool:
    """Did the new scan show that the exposure the old one PROVED is gone?

    The passive view of such a host was PROTECTED all along, so PROTECTED alone
    says nothing: every address that served the site must now be refused or
    unreachable. Exposures found passively are judged by their state as before."""
    if _exp_dict(old).get("confirmed_by") != "direct-check":
        return True
    after = _origin_states(new)
    serving = [k for k, s in _origin_states(old).items() if s == OC.SERVES_SITE]
    return bool(serving) and all(after.get(k) in OC.SETTLED for k in serving)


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

    # Exposure — the load-bearing signal. A regression is only a move to a
    # demonstrably-less-protected state on a host we could actually scan; a host
    # that became unreachable (new error) is a change carried by the error field.
    o_exp, n_exp = _exposure(old), _exposure(new)
    # With only an unnamed filter left, the host has no known edge, as on DIRECT. So
    # --verify must not turn the loss of one into a mere change.
    edgeless = _only_filter(new)
    if o_exp != n_exp or (edgeless and not _only_filter(old)):
        o_rank = _EXPOSURE_RANK.get(o_exp, 2)
        n_rank = _EXPOSURE_RANK["DIRECT"] if edgeless else _EXPOSURE_RANK.get(n_exp, 2)
        # A host that errored and showed no edge has no earlier state to fall from.
        # Answering again is not a regression, unless the answer is a finding.
        unseen = (old.get("error") and o_exp == "UNKNOWN"
                  and not _att(old).get("candidates")
                  and (not o_vendor or _att(old).get("role") == "origin"))
        worse = ((n_exp in _EXPOSED_STATES or edgeless) and n_rank > o_rank and not new.get("error")
                 and (not unseen or n_exp == "ORIGIN_EXPOSED"))
        # Direction is orthogonal to page-worthiness, and defined SYMMETRICALLY by
        # the demonstrable end state — not by rank alone. "regressed" is the paging
        # regression: a move to a demonstrably-EXPOSED state (DIRECT/ORIGIN_EXPOSED).
        # "improved" is its mirror: a move to the one demonstrably-PROTECTED state
        # (PROTECTED) — not an alert, but the exact review list when VALIDATING a
        # calibration change, since a wrongly-softened host is a false-safe.
        # Everything else is "lateral": a move to/from an UNCERTAIN state (UNKNOWN,
        # EDGE_UNVERIFIED) — a shift in certainty, not a demonstrable protection
        # delta — EITHER direction (DIRECT→EDGE_UNVERIFIED is a certainty gain, not
        # a protection gain, so it is NOT "improved"). Severity is unchanged, so the
        # regression count and CI exit code are untouched.
        better = (n_exp == "PROTECTED" and n_rank < o_rank and _exposure_was_closed(old, new))
        direction = ("regressed" if worse else
                     "improved" if better else "lateral")
        out.append({"field": "exposure", "severity": REGRESSION if worse else CHANGE,
                    "old": o_exp, "new": n_exp + (" (unnamed filter only)" if edgeless else ""),
                    "direction": direction})

    # A host that newly became inconsistent, or newly leaked an origin candidate.
    o_inc = bool(_exp_dict(old).get("inconsistent"))
    n_inc = bool(_exp_dict(new).get("inconsistent"))
    if n_inc and not o_inc:
        out.append({"field": "inconsistent", "severity": REGRESSION,
                    "old": False, "new": True})
    o_oc = {c.get("name") for c in _exp_dict(old).get("origin_candidates") or []
            if isinstance(c, dict)}
    n_oc = {c.get("name") for c in _exp_dict(new).get("origin_candidates") or []
            if isinstance(c, dict)}
    # drop a None name (a nameless candidate carries nothing actionable, and a
    # malformed/old baseline mixing None with a real name would crash sorted())
    for name in sorted(n for n in (n_oc - o_oc) if n is not None):
        out.append({"field": "origin_candidate", "severity": REGRESSION,
                    "old": None, "new": name})

    out.extend(_origin_changes(old, new))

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

    Returns ``{added, removed, changed, regressions, improved}`` where ``changed``
    is a list of ``{hostport, changes:[...]}``, ``regressions`` is the count of
    hosts carrying at least one regression (the number worth alerting on), and
    ``improved`` is the count of hosts whose exposure moved to a more-protected
    state (the review list when validating a calibration change — never a page).
    """
    # Tolerate a malformed baseline (a list of non-dicts, e.g. a target-json
    # file picked by mistake) — never raise on bad input. Duplicate hostports
    # keep the last occurrence (normal w4f output has unique hostports). Key
    # case-INSENSITIVELY: a hostname is case-insensitive in DNS, and w4f does not
    # lowercase a bare `--target` host, so `D.Example:443` vs `d.example:443`
    # across runs is the SAME host — keying it exactly would show removed+added
    # and MISS the regression (the dangerous direction for a monitoring gate).
    o_by = {str(r["hostport"]).lower(): r for r in old if isinstance(r, dict) and r.get("hostport")}
    n_by = {str(r["hostport"]).lower(): r for r in new if isinstance(r, dict) and r.get("hostport")}
    # display the real (current, else baseline) hostport, not the lowercased key
    added = sorted(n_by[k]["hostport"] for k in set(n_by) - set(o_by))
    removed = sorted(o_by[k]["hostport"] for k in set(o_by) - set(n_by))
    changed = []
    regressions = 0
    improved = 0
    for k in sorted(set(o_by) & set(n_by)):
        ch = _host_changes(o_by[k], n_by[k])
        if ch:
            changed.append({"hostport": n_by[k]["hostport"], "changes": ch})
            # A regression dominates: a host that regressed is counted there, never
            # also as "improved", so the two summary counts never double-count one
            # host (and `improved` stays "clean gains worth verifying").
            if any(c["severity"] == REGRESSION for c in ch):
                regressions += 1
            elif any(c.get("direction") == "improved" for c in ch):
                improved += 1
    return {"added": added, "removed": removed, "changed": changed,
            "regressions": regressions, "improved": improved}


def has_regressions(d: dict) -> bool:
    return d.get("regressions", 0) > 0
