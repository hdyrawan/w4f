"""Attribution model: observations -> evidence -> attribution -> state.

The scanner collects **observations** (DNS, TLS, certificate, HTTP, cookies,
redirects). ``fingerprint()`` turns the subset that matches a signature into
**evidence**, keeping the existing category/weight semantics. This module is
the layer above: it reads a finished result dict and says what the evidence
adds up to — which vendor, how strongly, on what basis, which alternatives
were in play, and, crucially, whether a single answer is warranted at all.

Pure functions over the existing result dict — no I/O, no new scanner data
structures, nothing to keep in sync. ``probe_one`` stores the output under
``result["attribution"]``; ``verdict`` is left untouched for compatibility.

The states exist because "no vendor name" has several very different causes,
and collapsing them loses the decision:

``ATTRIBUTED``   one candidate is best-evidenced; the vendor is named.
``AMBIGUOUS``    two or more edge candidates are too close to separate —
                 reported side by side rather than silently picking one.
``UNKNOWN``      the host was scanned and nothing matched. A real finding:
                 the observations are the lead for the next signature.
``INTERCEPTED``  something on the SCANNER's path re-signed the connection,
                 so the observed identity may belong to that box, not the
                 target. Never carries a vendor attribution.
``ERROR``        the host could not be probed at all AND no independent
                 evidence survived. A connect failure that still resolved a
                 vendor CNAME stays ATTRIBUTED with the error alongside —
                 DNS-level evidence is collected before the handshake and
                 does not stop being true because the socket failed.
"""

from __future__ import annotations

STATE_ATTRIBUTED = "ATTRIBUTED"
STATE_AMBIGUOUS = "AMBIGUOUS"
STATE_UNKNOWN = "UNKNOWN"
STATE_INTERCEPTED = "INTERCEPTED"
STATE_ERROR = "ERROR"

HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

# Bands over the existing 0-100 category-weight sum. HIGH needs more than any
# single category can supply (netblock 30 + cert 25 + cname 20 = 75), so it
# means several independent kinds of evidence agreed. LOW is the range a
# header/cookie-only match lands in — spoofable by the origin.
HIGH_AT = 70
MEDIUM_AT = 30

# Two edge candidates this close, both at MEDIUM or better, are not separable
# by the evidence — saying so beats picking the higher one and sounding sure.
AMBIGUITY_MARGIN = 8
AMBIGUITY_FLOOR = MEDIUM_AT

# Categories the origin cannot fabricate by echoing a header: ownership of
# an address range, a certificate, or a DNS delegation. A verdict resting
# only on the rest is a string anyone can set.
HARD_CATEGORIES = frozenset({"netblock", "cert", "cname", "ptr"})
# Evidence that actually identifies an ORIGIN host (mirrors the exposure
# engine): a header an origin merely echoes identifies nothing.
_ORIGIN_HARD = frozenset({"netblock", "ptr", "cname"})


def is_weak(basis) -> bool:
    """True when a basis rests ONLY on spoofable categories."""
    cats = set(basis or [])
    return bool(cats) and not (cats & HARD_CATEGORIES)


# Human labels for the signal categories, used by the verbose EVIDENCE block.
CATEGORY_LABELS = {
    "netblock": "Network",
    "cert": "Certificate",
    "cname": "CNAME",
    "ptr": "PTR",
    "headers": "HTTP",
    "http2": "HTTP/2 fingerprint",
    "cookies": "Cookie",
}


def confidence_band(score: float | None) -> str | None:
    """HIGH / MEDIUM / LOW for a 0-100 score, or None when there is none."""
    if score is None:
        return None
    if score >= HIGH_AT:
        return HIGH
    if score >= MEDIUM_AT:
        return MEDIUM
    return LOW


def role_of(match: dict) -> str:
    """`edge` (sits in front) or `origin` (the stack being fronted).

    Derived from the vendor's own `deployment`, so an origin layer under a
    real edge is never mistaken for a competing claim about the edge. Falls
    back to the signature table when the match itself carries no deployment
    — result trees written before that field existed, and any consumer that
    hand-builds a verdict entry, would otherwise promote every origin to a
    rival edge candidate and make attributions look ambiguous.
    """
    dep = match.get("deployment")
    if dep is None:
        from w4f.vendors import VENDORS
        dep = (VENDORS.get(match.get("vendor", "")) or {}).get("deployment")
    return "origin" if dep == "origin" else "edge"


def _speaks_for_itself(match: dict, redirected: bool = False) -> bool:
    """True when the evidence says this vendor answered, not just took part.

    DNS, address and certificate evidence qualifies, and so does the `server`
    header, which the outermost server normally sets. Other headers are passed
    along by whatever sits in front, so they only show the vendor is somewhere
    behind it. After a redirect to another host (``redirected``) even ``server``
    is that host's, so it does not show who answered at this one.
    """
    if HARD_CATEGORIES & set(match.get("categories") or []):
        return True
    return not redirected and any(i.get("category") == "headers"
               and i.get("detail", "").lower().startswith("server:")
               for i in match.get("evidence_items") or [])


def _split_related(edges: list[dict], by_vendor: dict,
                   redirected: bool = False) -> tuple[list, list, dict]:
    """Separate rival edges from matches that describe the same edge twice.

    Returns (rivals, related, support). An add-on yields to its parent
    (``product_of``). A platform and the network that carries it (``runs_on``)
    are never rivals: the platform is the edge if it speaks for itself,
    otherwise the network is. ``support`` is the best carrier score behind a
    platform, so that network evidence is not thrown away with its name.
    """
    from w4f.vendors import VENDORS

    def declared(cand: dict, key: str) -> set[str]:
        return set((VENDORS.get(cand["vendor"]) or {}).get(key) or [])

    names = {c["vendor"] for c in edges}
    hidden = {c["vendor"] for c in edges if declared(c, "product_of") & names}
    support: dict[str, int] = {}
    carried = [(c, declared(c, "runs_on") & (names - hidden))
               for c in edges if c["vendor"] not in hidden]
    carried = [(c, nets) for c, nets in carried if nets]

    def outranked(nets: set[str]) -> bool:
        # After a redirect the platform's `server` header is another host's. It yields
        # to a carrier this host's own evidence names, not to one seen over there too.
        return redirected and any(
            HARD_CATEGORIES & set(by_vendor.get(n, {}).get("categories") or []) for n in nets)

    own = [(c, nets) for c, nets in carried
           if _speaks_for_itself(by_vendor.get(c["vendor"], {}), outranked(nets))]
    for cand, nets in carried:
        carrier = max(c["score"] for c in edges if c["vendor"] in nets)
        sharing = [c["score"] for c, other in own if nets & other]
        if (cand, nets) not in own:
            hidden.add(cand["vendor"])
        elif len(sharing) == 1:
            hidden |= nets
            support[cand["vendor"]] = carrier
        elif carrier >= max(sharing):
            # several platforms claim one network: it is the safer answer
            hidden.add(cand["vendor"])
        else:
            # unless they are better evidenced, and then they compete
            hidden |= nets
    rivals = [c for c in edges if c["vendor"] not in hidden]
    rivals.sort(key=lambda c: -max(c["score"], support.get(c["vendor"], 0)))
    return rivals, [c for c in edges if c["vendor"] in hidden], support


def _is_addon(match: dict) -> bool:
    """A defensive add-on (bot-management) that rides ALONGSIDE the edge rather
    than being the edge. Falls back to the signature table like role_of, so a
    re-read result tree or a hand-built verdict is classified consistently."""
    if match.get("addon"):
        return True
    from w4f.vendors import VENDORS
    return bool((VENDORS.get(match.get("vendor", "")) or {}).get("addon"))


def _candidate(match: dict) -> dict:
    """Project a verdict entry into the attribution view (no new facts)."""
    score = match.get("confidence", 0)
    out = {
        "vendor": match.get("vendor", ""),
        "score": score,
        "confidence": confidence_band(score),
        "basis": list(match.get("categories") or []),
        "role": role_of(match),
    }
    if _is_addon(match):
        out["addon"] = True
    if match.get("deployment"):
        out["deployment"] = match["deployment"]
    if match.get("ranges_contradict"):
        out["ranges_contradict"] = True
    return out


def evidence_for(match: dict) -> list[dict]:
    """Evidence behind one candidate, grouped by category, strongest first.

    Uses the structured items the fingerprint loop records. Result trees
    written before this existed carry only the formatted strings, so those
    degrade to an ungrouped list rather than raising.
    """
    items = match.get("evidence_items")
    if not items:
        return [{"category": "", "label": "", "details": list(match.get("evidence") or [])}]
    order = {c: i for i, c in enumerate(CATEGORY_LABELS)}
    grouped: dict[str, list[str]] = {}
    for item in items:
        grouped.setdefault(item.get("category", ""), []).append(item.get("detail", ""))
    out = []
    for cat in sorted(grouped, key=lambda c: order.get(c, 99)):
        out.append({
            "category": cat,
            "label": CATEGORY_LABELS.get(cat, cat or "?"),
            "details": [d for d in grouped[cat] if d],
        })
    return out


def observations(result: dict) -> list[tuple[str, str]]:
    """(label, value) facts the scan collected, independent of any vendor.

    What UNKNOWN and INTERCEPTED hosts are reported with: the scan found
    something, it just does not name a vendor. Deliberately a view over the
    result dict — the scanner keeps owning the facts.
    """
    tls = result.get("tls") or {}
    cert = tls.get("cert") or result.get("cert") or {}
    http = tls.get("http") or {}
    out: list[tuple[str, str]] = []
    ips = result.get("ips") or []
    if ips:
        out.append(("IP", ", ".join(ips[:3])))
    if result.get("cname"):
        out.append(("CNAME", result["cname"][0]))
    if result.get("ptr"):
        out.append(("PTR", result["ptr"][0]))
    if tls.get("tls_version"):
        alpn = f" {tls['alpn']}" if tls.get("alpn") else ""
        out.append(("TLS", f"{tls['tls_version'].replace('TLSv', '')}{alpn}"))
    issuer = cert.get("issuer_org") or cert.get("issuer")
    if issuer:
        out.append(("Issuer", str(issuer).split(",")[0]))
    if cert.get("spki_sha256"):
        out.append(("SPKI", cert["spki_sha256"][:16] + "…"))
    server = (http.get("headers") or {}).get("server")
    if server:
        out.append(("HTTP", server))
    elif http.get("status"):
        out.append(("HTTP", http["status"]))
    hint = https_rr_summary(result)
    if hint:
        out.append(("HTTPS-RR", hint))
    return out


def https_rr_summary(result: dict) -> str:
    """One-line summary of the HTTPS (type 65) DNS record, or "" if none.

    A passive, modern observation (RFC 9460): ALPN (h3 support), the ECH
    posture and its distinctive public_name (e.g. `cloudflare-ech.com`), and
    the published edge hints. Observation only — it feeds no attribution here.
    """
    https = result.get("https") or {}
    if not https:
        return ""
    bits: list[str] = []
    if https.get("alpn"):
        bits.append(",".join(https["alpn"]))
    if https.get("ech"):
        pn = https.get("ech_public_name")
        bits.append(f"ECH({pn})" if pn else "ECH")
    hints = (https.get("ipv4hint") or []) + (https.get("ipv6hint") or [])
    if hints:
        bits.append(f"hint {hints[0]}")
    return " ".join(bits)


def attribute(result: dict) -> dict:
    """Interpret a finished result: state, primary candidate, alternatives.

    Precedence is deliberate. Interception outranks everything because the
    identity on the wire may not be the target's at all; a surviving verdict
    outranks an error because DNS evidence is collected before the handshake
    and remains valid after it fails.
    """
    verdict = result.get("verdict") or []
    candidates = [_candidate(m) for m in verdict]
    attribution: dict = {
        "state": STATE_UNKNOWN,
        "vendor": None,
        "score": None,
        "confidence": None,
        "basis": [],
        "role": None,
        "alternatives": [],
        "layers": [],
        "related": [],
        "evidence": [],
    }
    if result.get("error"):
        attribution["error"] = result["error"]

    if result.get("interception"):
        # The observed identity may belong to the box on our path. Report the
        # interception and the raw observations; never a vendor attribution.
        attribution["state"] = STATE_INTERCEPTED
        attribution["interception"] = result["interception"]
        attribution["observations"] = observations(result)
        return attribution

    if not candidates:
        attribution["state"] = STATE_ERROR if result.get("error") else STATE_UNKNOWN
        attribution["observations"] = observations(result)
        return attribution

    # Only EDGE candidates compete for the edge. An origin stack underneath a
    # real edge (imperva in front of nginx) is a layer, not a rival claim, and
    # an add-on or carrier network of a matched edge is the same edge.
    #
    # A bot-management ADD-ON (datadome, perimeterx, …) rides ALONGSIDE the edge
    # — a defensive service, never a rival CDN. Excluding it from the edge race
    # stops it tie-blocking a real (often header-only) small CDN into UNKNOWN. It
    # becomes an add-on of the edge (related); only when NO edge matched is the
    # add-on itself the recognised defence (primary).
    all_edges = [c for c in candidates if c["role"] == "edge" and not c.get("addon")]
    addon_cands = sorted((c for c in candidates if c.get("addon")),
                         key=lambda c: -c["score"])
    by_vendor = {m.get("vendor", ""): m for m in verdict}
    edges, related, support = _split_related(all_edges, by_vendor,
                                             bool(result.get("evidence_split")))
    if edges:
        related = related + addon_cands            # add-ons of the real edge
    elif addon_cands:
        related = related + addon_cands[1:]         # strongest add-on is primary
    attribution["related"] = related

    def weight(cand: dict) -> int:
        return max(cand["score"], support.get(cand["vendor"], 0))

    # An origin is primary only when no edge matched at all, however well
    # evidenced it is: an EC2 PTR says where a host runs, not what fronts it.
    # A recognised add-on outranks a bare origin as the primary defence.
    primary = (edges[0] if edges
               else addon_cands[0] if addon_cands else candidates[0])
    rest = [c for c in candidates if c is not primary and c not in related]
    tied = [c for c in edges
            if weight(c) >= AMBIGUITY_FLOOR
            and weight(edges[0]) - weight(c) <= AMBIGUITY_MARGIN] if edges else []

    if len(tied) > 1:
        attribution["state"] = STATE_AMBIGUOUS
        attribution["candidates"] = tied
        rest_amb = [c for c in rest if c not in tied]
        attribution["alternatives"] = [c for c in rest_amb if c["role"] == "edge"]
        attribution["layers"] = [c for c in rest_amb if c["role"] == "origin"]
        # evidence for each tied candidate, so the reader can break the tie
        for cand in tied:
            cand["evidence"] = evidence_for(by_vendor.get(cand["vendor"], {}))
        return attribution

    # HARDENING (v0.1.42): all edge candidates weak AND too close to
    # separate below the ambiguity floor -> UNKNOWN. Without this a
    # low-score close call (network PTR vs HTTP header, e.g.) silently
    # became ATTRIBUTED to whichever weak candidate happened to score a
    # few points higher — a confident answer built on near-tied weak
    # evidence. A correct UNKNOWN beats that.
    if (len(edges) >= 2
            and weight(edges[0]) < AMBIGUITY_FLOOR
            and weight(edges[0]) - weight(edges[1]) <= AMBIGUITY_MARGIN):
        attribution["state"] = STATE_UNKNOWN
        attribution["candidates"] = edges
        # a recognised origin under the (unresolved) edge is still a LAYER of the
        # stack, not a rival; surface it rather than dropping it on this return
        attribution["layers"] = [c for c in rest if c["role"] == "origin"]
        for cand in edges:
            cand["evidence"] = evidence_for(by_vendor.get(cand["vendor"], {}))
        return attribution

    # Range-mismatch calibration: the best edge rests only on a header/cookie
    # for a vendor whose COMPLETE edge ranges do not contain this host (flagged
    # upstream). A spoofable header the vendor's own network contradicts cannot
    # carry a confident attribution — report UNKNOWN with the unconfirmed
    # candidate recorded, never name the vendor the header claimed.
    #
    # But defer when an ORIGIN candidate HARD-explains the IP (an EC2 PTR, a
    # netblock or an origin CNAME — never a header, which explains nothing):
    # that is an edge header seen on a directly-reachable origin, a genuine
    # origin EXPOSURE the exposure engine reads from exactly this attribution,
    # not a range mismatch. Mirror exposure's own origin test ({netblock, ptr,
    # cname}); a header-only origin match must NOT suppress the guard.
    _origin_explains = any(
        c["role"] == "origin" and (set(c.get("basis") or []) & _ORIGIN_HARD)
        for c in candidates)
    # ...or when a product_of CHILD of this edge confirms it. A child
    # (cloudflare-waf under cloudflare, fastly-waf under fastly) matches ONLY on
    # the edge's own DISTINCTIVE markers (cf-waf-rule-id, __cf_bm, cf-mitigated,
    # …) — never the generic `server` string — so its presence IS the
    # distinctive operational evidence trap #10 says disarms this calibration on
    # a BYOIP / partner-network edge. The flag is computed per-vendor in
    # fingerprint() and _split_related hides the child in `related`, so the child
    # is invisible to the parent's flag; look for it here. A child that is itself
    # range-contradicted (rested on a generic header) does not count.
    from w4f.vendors import VENDORS as _V

    def _parents(vendor: str) -> set:
        rel = (_V.get(vendor) or {}).get("product_of")
        return {rel} if isinstance(rel, str) else set(rel or ())
    _confirmed_by_product = any(
        primary["vendor"] in _parents(c["vendor"]) and not c.get("ranges_contradict")
        for c in related)
    if (primary.get("ranges_contradict") and primary["role"] == "edge"
            and not _origin_explains and not _confirmed_by_product):
        attribution["state"] = STATE_UNKNOWN
        attribution["header_mismatch"] = primary["vendor"]
        primary["evidence"] = evidence_for(by_vendor.get(primary["vendor"], {}))
        attribution["candidates"] = [primary]
        attribution["observations"] = observations(result)
        return attribution

    attribution["state"] = STATE_ATTRIBUTED
    attribution["vendor"] = primary["vendor"]
    attribution["score"] = primary["score"]
    attribution["confidence"] = primary["confidence"]
    attribution["basis"] = primary["basis"]
    attribution["role"] = primary["role"]
    if primary.get("deployment"):
        attribution["deployment"] = primary["deployment"]
    # An origin under a real edge is a LAYER of the stack, not a rival claim
    # about the edge. Keeping them in one "alternatives" list invited exactly
    # the misreading this split removes.
    attribution["alternatives"] = [c for c in rest if c["role"] == "edge"]
    attribution["layers"] = [c for c in rest if c["role"] == "origin"]
    attribution["evidence"] = evidence_for(
        next(m for m in verdict if m.get("vendor", "") == primary["vendor"]))
    return attribution


__all__ = [
    "CATEGORY_LABELS", "HARD_CATEGORIES", "HIGH", "LOW", "MEDIUM",
    "STATE_AMBIGUOUS", "STATE_ATTRIBUTED", "STATE_ERROR",
    "STATE_INTERCEPTED", "STATE_UNKNOWN",
    "attribute", "confidence_band", "evidence_for", "https_rr_summary",
    "is_weak", "observations", "role_of",
]
