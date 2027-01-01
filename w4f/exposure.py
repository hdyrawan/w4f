"""Exposure analysis: does the detected edge actually protect this host?

Pure functions over a finished result dict (optionally a set of peers that
share a registrable domain). No I/O, no new observations, no third-party
data — everything is derived from what the passive scan already collected:
the resolved IPs, the edge attribution and its basis, vendor-published
edge ranges, reverse-DNS, and the certificate SANs handed back in the
handshake. This keeps the module inside the "works offline against the
target" rule while answering the question a security engineer actually has:
*where is the edge NOT in the path?*

The states are deliberately conservative — the same calibration ethos as
attribution. A verdict of "exposed" is only raised when the evidence is
specific (the edge claim rests on a settable label AND the address is
demonstrably a raw origin). Everything weaker is reported as UNVERIFIED,
never as a false accusation.

Known limitation: a hosting platform whose identity is only a settable label
(e.g. a site on a PaaS that runs on a public cloud) can read as ORIGIN_EXPOSED
when its address resolves into that cloud — treat such a result as a lead to
confirm, like any other.
"""

from __future__ import annotations

import ipaddress

from w4f import attribution as ATT

# Exposure states, strongest finding first.
PROTECTED = "PROTECTED"            # an IP sits inside the detected edge's range
ORIGIN_EXPOSED = "ORIGIN_EXPOSED"  # edge claimed only by spoofable evidence AND the IP is a raw origin
EDGE_UNVERIFIED = "EDGE_UNVERIFIED"  # edge named, but the IP can't be confirmed as the edge's
DIRECT = "DIRECT"                  # no edge recognised. A silent WAF may still be there
UNKNOWN = "UNKNOWN"                # not enough to say (no IP, error, interception)

# A certificate this close to expiry that has NOT already renewed is a finding:
# ACME issuers (90-day Let's Encrypt) renew ~30 days out, so a cert inside this
# window is a renewal that is failing, not a healthy mid-cycle cert.
CERT_SOON_DAYS = 14
# ...but a short-lived cert is observed mid-life with few days left by design
# (Let's Encrypt's 6-day profile; the CA/Browser-Forum move toward ~47-day
# maximum validity). A flat 14-day window would flag every healthy one. So the
# window is the TIGHTER of CERT_SOON_DAYS or this fraction of the cert's OWN
# lifetime: for normal/long certs the absolute floor rules; for short-lived
# certs it tightens proportionally, so a healthy one is never flagged mid-life.
CERT_SOON_RATIO = 0.2


INF = float("inf")


def _cert_lifetime_days(cert: dict) -> float | None:
    """Total validity span (not_after - not_before) in days, or None if the
    cert did not carry both parseable timestamps."""
    import datetime as _dt
    nb, na = cert.get("not_before"), cert.get("not_after")
    if not nb or not na:
        return None
    try:
        span = (_dt.datetime.fromisoformat(na) - _dt.datetime.fromisoformat(nb))
    except (ValueError, TypeError):
        return None
    return span.total_seconds() / 86400.0


def cert_health(cert: dict, soon_days: int = CERT_SOON_DAYS,
                soon_ratio: float = CERT_SOON_RATIO) -> str | None:
    """Passive TLS-hygiene read of a parsed certificate: ``expired`` once
    ``not_after`` has passed, ``expiring`` when it is within the soon-window of
    expiry, ``ok`` otherwise, and ``None`` when the cert carried no expiry
    (nothing was parsed — a DNS/TLS failure, or a degraded read).

    The soon-window is the TIGHTER of ``soon_days`` or ``soon_ratio`` of the
    cert's own total lifetime, so a short-lived cert (observed mid-life with
    few days left by design) is not mistaken for a failing renewal. When the
    lifetime is unknown (no parseable not_before/not_after) the absolute
    ``soon_days`` floor is used.

    This is an OBSERVATION about the host's own certificate hygiene, strictly
    orthogonal to both edge attribution (who fronts the host) and the exposure
    verdict (whether that edge protects it): an expired cert neither names an
    edge nor exposes an origin. It reads only the certificate already parsed
    from the single handshake — and sends nothing.
    """
    cert = cert or {}
    days = cert.get("days_remaining")
    if days is None:
        return None
    try:                                      # a hand-crafted or cross-version
        days = float(days)                    # result may carry a non-numeric
    except (TypeError, ValueError):           # days_remaining; never raise at
        return None                           # render time (as cert_weak_crypto
    if days != days or days in (INF, -INF):   # guards key_size). NaN/Inf -> unknown.
        return None
    if days < 0:
        return "expired"
    threshold = float(soon_days)
    life = _cert_lifetime_days(cert)
    if life is not None and life > 0:
        threshold = min(threshold, soon_ratio * life)
    if days <= threshold:
        return "expiring"
    return "ok"


# Minimum acceptable key sizes (NIST SP 800-131A / CA-Browser Forum Baseline
# Requirements). EdDSA keys (Ed25519/Ed448) report key_size 0 but are strong —
# never judged by bits. An unknown key_type (no floor here) is not flagged.
_MIN_KEY_BITS = {"RSA": 2048, "DSA": 2048, "EC": 256, "EllipticCurve": 256}
_STRONG_KEYLESS = {"Ed25519", "Ed448"}
# Deprecated / broken signature-hash tokens (lower-cased substring match on the
# signature-algorithm name). SHA-1 has practical collisions; MD2/4/5 are broken.
_WEAK_SIG_HASHES = ("md2", "md4", "md5", "sha1")


def cert_weak_crypto(cert: dict) -> list[str]:
    """Passive weak-cryptography read of a parsed certificate: a deprecated
    signature hash (SHA-1, MD5) or an undersized public key (RSA/DSA < 2048,
    EC < 256). Returns a list of short reason strings, empty when the cert is
    cryptographically sound.

    Same TLS-hygiene dimension as :func:`cert_health` and just as orthogonal to
    edge attribution and the exposure verdict — weak crypto neither names an
    edge nor exposes an origin. It reads only the ``signature``/``key_type``/
    ``key_size`` already parsed from the single handshake and sends nothing.
    SHA-1 matching is substring-based on the algorithm NAME ("sha256" never
    contains "sha1"); an unnamed/dotted OID or an unknown key type is left
    unflagged (conservative — never a false accusation).
    """
    cert = cert or {}
    reasons: list[str] = []
    sig = str(cert.get("signature") or "").lower()
    for _h in _WEAK_SIG_HASHES:
        if _h in sig:
            reasons.append(f"deprecated signature ({_h.upper()})")
            break
    kt = str(cert.get("key_type") or "")
    if kt not in _STRONG_KEYLESS:
        floor = _MIN_KEY_BITS.get(kt)
        try:                                     # a hand-crafted result may
            ks = int(cert.get("key_size") or 0)  # carry a non-int key_size;
        except (TypeError, ValueError):          # never raise at render time
            ks = 0
        if floor and 0 < ks < floor:
            reasons.append(f"undersized {kt} key ({ks}-bit)")
    return reasons

# Reverse-DNS suffixes that mark an address as a raw compute/hosting origin
# rather than a CDN/WAF edge. Hostname-free, vendor-infrastructure only.
_ORIGIN_PTR = (
    "compute.amazonaws.com", "compute-1.amazonaws.com", "your-server.de",
    "secureserver.net", "ovh.net", "ovh.ca", "vultrusercontent.com",
    "googleusercontent.com", "cloudwaysapps.com", "contabo.net",
    "clients.your-server.de", "static.hetzner.com", "linodeusercontent.com",
    "digitalocean.com", "linode.com", "members.linode.com",
    # keep in step with the origin-deployment signatures (test_origin_ptr_parity):
    "contaboserver.net", "choopa.net", "scw.cloud", "leaseweb.com",
    "kasserver.com", "ispgateway.de", "rzone.de", "home.pl",
)


def _ips(result: dict) -> list:
    out = []
    for ip in result.get("ips") or []:
        try:
            out.append(ipaddress.ip_address(ip))
        except ValueError:
            pass
    return out


def _ip_in_edge_range(result: dict, vendor: str) -> bool | None:
    """True/False if any IP is in the vendor's published ranges; None if the
    vendor publishes none (so membership cannot be decided)."""
    from w4f.vendors import VENDORS, vendor_nets
    if not (VENDORS.get(vendor) or {}).get("nets"):
        return None
    nets = vendor_nets(vendor)
    ips = _ips(result)
    if not ips:
        return None
    # cannot decide membership across address families (e.g. an IPv6-only host
    # against a vendor that publishes only IPv4 ranges) — say so, don't say "no"
    if not ({ip.version for ip in ips} & {n.version for n in nets}):
        return None
    return any(ip in n for n in nets for ip in ips if ip.version == n.version)


def _range_family_gap(result: dict, vendor: str) -> str | None:
    """When membership is undecided (`_ip_in_edge_range` → None) distinguish the
    two reasons: the vendor publishes ranges but NONE in the host's address
    family (return the host's family label, e.g. "IPv6"), versus the vendor
    publishing no ranges at all (return None). Lets the reason text say
    "publishes no IPv6 ranges" instead of the false "has no published ranges"."""
    from w4f.vendors import VENDORS, vendor_nets
    if not (VENDORS.get(vendor) or {}).get("nets"):
        return None
    ips = _ips(result)
    nets = vendor_nets(vendor)
    if not ips or not nets:
        return None
    fams = {ip.version for ip in ips}
    if fams & {n.version for n in nets}:
        return None
    return "IPv6" if 6 in fams else "IPv4"


def _ptr_is_origin(ptrs) -> bool:
    """True when any PTR carries a known raw-hosting suffix (per-label match)."""
    for p in ptrs or []:
        p = str(p).lower().rstrip(".")
        if any(p == s or p.endswith("." + s) for s in _ORIGIN_PTR):
            return True
    return False


def _origin_ips(outside: list, ptrs, ptr_by_ip) -> list:
    """Of `outside` (addresses outside every edge range), which are raw hosting
    origins? An address qualifies when it carries a raw-origin PTR OR sits inside
    an origin provider's own published range (``_in_origin_range`` — the only
    signal for a cloud that sets no PTR, e.g. OCI). When per-IP reverse DNS
    (``ptr_by_ip``) is available each address is judged on ITS OWN PTR — so a CDN
    BYOIP address sharing the record is not swept in with the real origin. Without
    it (an older result, or when per-IP reverse DNS was collected for no address)
    this falls back to the name-level rule: every out-of-range address when the
    NAME carries any origin PTR — the conservative, unchanged prior behaviour (a
    lead the human disambiguates, never a false accusation)."""
    if not ptr_by_ip and _ptr_is_origin(ptrs):
        return list(outside)
    return [ip for ip in outside
            if _ptr_is_origin((ptr_by_ip or {}).get(ip)) or _in_origin_range(ip)]


def _in_origin_range(ip: str) -> bool:
    """Is this address in a range an ORIGIN provider publishes as its own?
    Stronger than a PTR, and the only signal for a cloud that sets none (OCI)."""
    from w4f.vendors import VENDORS, vendor_nets
    addr = ipaddress.ip_address(ip)
    return any(addr.version == net.version and addr in net
               for name, rules in VENDORS.items()
               if rules.get("deployment") == "origin" and rules.get("nets")
               for net in vendor_nets(name))


def _looks_like_origin(result: dict) -> bool:
    """The address is a raw compute/hosting origin: an origin-role signature
    matched it, or a PTR carries a known hosting suffix."""
    for m in result.get("verdict") or []:
        if ATT.role_of(m) == "origin" and (m.get("categories") or []):
            # an origin server/stack was positively fingerprinted
            if set(m["categories"]) & {"netblock", "ptr", "cname"}:
                return True
    return _ptr_is_origin(result.get("ptr"))


def _vendor_corresponds(block_vendor: str | None, edge_vendor: str | None) -> bool:
    """Does a block-page vendor name the same edge as `edge_vendor` (or a
    product/sublabel of it)? Exact match, a hyphen-suffixed sublabel
    (``f5`` / ``f5-asm``), or a ``product_of`` relationship
    (``aws-cloudfront`` / ``aws-waf`` — the WAF IS that edge's enforcement
    point). A different vendor is a genuine conflict and must NOT confirm the
    edge. ``runs_on`` is deliberately EXCLUDED: it is the shared-infra link a
    platform has to the network under it (``shopify`` runs_on ``cloudflare``),
    so a block page from the underlying network would otherwise falsely
    "confirm" the platform edge — the exact parent/shared-infra overreach
    AGENTS.md's specificity rule rejects."""
    if not block_vendor or not edge_vendor:
        return False
    if block_vendor == edge_vendor:
        return True
    if block_vendor.startswith(edge_vendor + "-") or edge_vendor.startswith(block_vendor + "-"):
        return True
    from w4f.vendors import VENDORS

    def _products(v: str) -> set:
        r = (VENDORS.get(v) or {}).get("product_of")
        if isinstance(r, str):
            return {r}
        return set(r or ())

    return edge_vendor in _products(block_vendor) or block_vendor in _products(edge_vendor)


def only_http(candidate: dict) -> bool:
    """True when nothing but headers and cookies names this vendor."""
    return set(candidate.get("basis") or []) <= {"headers", "cookies"}


def _http_from_elsewhere(result: dict) -> str | None:
    """The host that really sent the headers, cookies and passive block page, when
    a redirect led to another one. They describe that host's edge; nothing in them
    was sent by the address of the host being assessed."""
    split = result.get("evidence_split")
    return (split.get("http_host") or None) if isinstance(split, dict) else None


def _own_block(result: dict) -> dict | None:
    """The block page that speaks for THIS host: not a middlebox's, and not a
    passive one sent by the host a redirect led to. --verify follows no redirect,
    so the page it provokes is always the scanned host's own."""
    blk = result.get("block")
    if not isinstance(blk, dict) or blk.get("interception"):
        return None
    if blk.get("source") != "verify" and _http_from_elsewhere(result):
        return None
    return blk


def _block_confirms_edge(result: dict, att: dict) -> bool:
    """A non-interception block page whose vendor corresponds to the attributed
    edge is decisive proof the edge is inline: the edge returned its OWN refusal
    page (passive, or provoked by --verify), so the traffic demonstrably passed
    through it. Interception pages are already kept out of ``result['block']``."""
    blk = _own_block(result)
    if blk is None:
        return False
    return _vendor_corresponds(blk.get("vendor"), att.get("vendor"))


def _rrset_origin(result: dict, vendor: str) -> dict | None:
    """Mixed-A-record bypass: the detected edge IS confirmed on one resolved IP
    (inside its published range), but ANOTHER resolved IP of the SAME name sits
    outside every edge range AND the name's reverse DNS is a raw hosting origin.
    That origin shares the host's A-record with the edge and is reachable
    directly, bypassing it — the classic "origin left in DNS next to the CDN".

    Reuses the ORIGIN_EXPOSED standard (outside every edge range AND [a raw-origin
    PTR or an origin provider's published range]), so a CDN's own BYOIP address —
    outside the published list, carrying no hosting PTR and in no origin provider's
    range (trap #10) — is NOT accused. Like
    :func:`origin_candidate`, the finding is name-level: ``scanner.resolve``
    returns one flat PTR list per name, not a PTR per address, so every
    out-of-range address is reported and the human confirms which is the origin.
    Gated on the edge being range-confirmed so a plain origin host (no edge in
    the A-record) never trips it — that is DIRECT, not a bypass."""
    if _ip_in_edge_range(result, vendor) is not True:
        return None
    outside = [str(a) for a in _ips(result) if not _ip_in_any_edge_range(a)]
    origins = _origin_ips(outside, result.get("ptr"), result.get("ptr_by_ip"))
    if not origins:
        return None
    return {"name": result.get("host"), "ips": origins, "via": "rrset",
            "why": "a raw-origin IP shares this name's A-record with the edge, "
                   "outside every edge range — reachable directly, bypassing it"}


def _carrier_edge(result: dict, att: dict) -> str | None:
    """The attributed platform's OWN range cannot place the IP, but a CARRIER it
    ``runs_on`` IS netblock-confirmed on the resolved address — so the platform is
    genuinely fronted by that carrier edge (PROTECTED), not merely header-named.
    Returns the carrier vendor name, or None.

    A platform that speaks for itself (Netlify/Vercel/GitHub-Pages carry a
    ``server:`` header) stays the primary ``vendor``; the attribution engine then
    demotes the real carrier edge into ``related`` with HARD ``netblock``
    evidence that ``assess`` otherwise discards. Deliberately narrow — reuses the
    attribution the scan already produced and the same membership test the
    primary gets. Each clause blocks a distinct false-PROTECTED:

      (a) a real EDGE role, not an origin layer or a bot add-on
          -> blocks an origin cloud / an add-on masquerading as the edge;
      (b) HARD, AUTHORITATIVE evidence: the resolved IP is actually inside the
          carrier's PUBLISHED range (``_ip_in_edge_range is True``, with
          ``netblock`` in its basis as corroboration), never a spoofable header
          -> blocks a header-only carrier and a spoofed platform header on a raw
          origin (the carrier simply is not in range);
      (c) the attributed primary genuinely ``runs_on`` the carrier
          -> blocks an unrelated edge that merely co-occurs in ``related``.
    """
    from w4f.vendors import VENDORS
    primary = att.get("vendor")
    if not primary:
        return None
    runs_on = set((VENDORS.get(primary) or {}).get("runs_on") or [])
    if not runs_on:
        return None
    for rc in att.get("related") or []:
        name = rc.get("vendor")
        if name not in runs_on:                            # (c)
            continue
        if rc.get("role") != "edge" or rc.get("addon"):    # (a)
            continue
        if "netblock" not in (rc.get("basis") or []):      # (b) corroboration
            continue
        if _ip_in_edge_range(result, name) is True:        # (b) authoritative membership
            return name
    return None


# Headers that hold a product name, not something about this request.
_LABEL_HEADERS = frozenset({"server", "x-powered-by", "powered-by", "x-cdn", "x-generator"})


def _handled_by(result: dict, vendor: str) -> bool:
    """True when the response carries a header or cookie that the vendor, or its own
    WAF product, adds while handling a request. Fixed labels do not count: an origin
    can send those itself."""
    from w4f.vendors import VENDORS
    names = {vendor} | {v for v, rules in VENDORS.items()
                        if vendor in (rules.get("product_of") or [])}
    return any(e.startswith("cookie:")
               or (e.startswith("header ")
                   and e[len("header "):].partition(":")[0].lower() not in _LABEL_HEADERS)
               for m in result.get("verdict") or [] if m.get("vendor") in names
               for e in map(str, m.get("evidence") or []))


def _redirect_reason(vendor: str, elsewhere: str) -> str:
    return (f"{vendor} was seen only at {elsewhere}, where this host redirects; nothing "
            f"shows that {vendor} is in front of this host's own address")


def filter_codes(result: dict) -> tuple[str, str] | None:
    """(ordinary, probe) codes of a ``request_filter`` finding, such as ("200", "403")
    or ("redirect", "403"). Codes only: the rest of a status line is remote text."""
    found = result.get("request_filter")
    if not isinstance(found, dict):
        return None
    codes = tuple(_re.sub(r"^HTTP/[0-9.]+ +([0-9]{3})(?: .*)?$", r"\1", str(found.get(k) or ""))
                  for k in ("ordinary", "probe"))
    return codes if all(_re.fullmatch(r"[0-9]{3}|redirect", c) for c in codes) else None


# What --verify saw, in result["verify"]. `why` is set only for INCONCLUSIVE.
BLOCK_PAGE = "block-page"               # refused, by a page that names a product
REQUEST_FILTER = "request-filter"       # refused, by nobody we can name
NOT_REFUSED = "not-refused"             # which is not the same as "no WAF"
INCONCLUSIVE = "inconclusive"
VERIFY_OUTCOMES = (BLOCK_PAGE, REQUEST_FILTER, NOT_REFUSED, INCONCLUSIVE)
VERIFY_WHY = {
    "rate-limited": "it was rate limited",
    "timed-out": "it timed out",
    "closed": "the connection was closed or reset",
    "no-connection": "no connection was made for it",
    "no-http": "the answer was not HTTP",
    "other-status": "its status has other everyday causes",
    "redirected": "it was redirected, and an ordinary request for / was not, or went elsewhere",
    "ordinary-refused": "an ordinary request was refused or failed too",
    "nothing-to-compare": "there was no ordinary request for / to compare it with",
    "own-side": "something on the scanner's own side may have answered",
}


def verify_outcome(result: dict) -> tuple[str, str] | None:
    """(outcome, why in words or "") of the ``verify`` record. None when --verify did
    not run, or the record is from a damaged file."""
    v = result.get("verify")
    if not isinstance(v, dict) or v.get("outcome") not in VERIFY_OUTCOMES:
        return None
    why = v.get("why")
    return v["outcome"], VERIFY_WHY.get(why, "") if isinstance(why, str) else ""


def verify_text(result: dict) -> str:
    """The --verify outcome in words, when nothing else in a report tells it."""
    outcome, why = verify_outcome(result) or (None, "")
    if outcome == NOT_REFUSED:
        return "the --verify request was not refused; that does not rule out a WAF"
    if outcome == INCONCLUSIVE:
        return "--verify could not tell" + (f": {why}" if why else "")
    return ""


def _direct_reason(result: dict) -> str:
    return "no CDN or WAF recognised; " + (verify_text(result) or (
        "a silent WAF can't be ruled out (--verify can look for one, on systems you may test)"))


def filter_is_all_we_know(result: dict) -> bool:
    """True when an unnamed filter is the only reason this host is not DIRECT. Such a
    host has no known edge: there is nothing to look for a way around, and losing an
    edge it had, or lacking the one its siblings have, matters as much as on DIRECT."""
    return bool(filter_codes(result)) and assess(
        {**result, "request_filter": None})["exposure"] == DIRECT


def assess(result: dict) -> dict:
    """Single-host exposure assessment (no peer context)."""
    att = result.get("attribution") or ATT.attribute(result)
    state = att.get("state")
    out = {"exposure": UNKNOWN, "edge": att.get("vendor"), "reason": ""}

    if state == ATT.STATE_INTERCEPTED:
        out["reason"] = "a middlebox on the scanner's path answered; cannot assess the target"
        return out
    if not _ips(result):
        out["reason"] = "no address resolved"
        return out

    # A non-interception block page is the strongest inline-edge proof the scan
    # can hold (the host served the edge's OWN refusal page), so reconcile it
    # with the verdict below. It carries its own provenance (passive vs verify).
    # Computed BEFORE the error gate: a --verify block page that demonstrably
    # filtered our probe still proves a WAF even if the passive GET also errored.
    blk = _own_block(result)
    block_vendor = blk.get("vendor") if blk else None
    elsewhere = _http_from_elsewhere(result)
    block_src = (blk.get("source") if blk else None) or "unknown"

    # A host that errored (DNS/TLS/HTTP failure, refused connection, timeout)
    # did NOT answer, so "no edge recognised" (DIRECT) would say too much: there was
    # nothing to recognise one in. Exposure is UNKNOWN. (mTLS is NOT an error: the
    # certificate-required alert is the `mtls` finding, result['error'] is unset,
    # so that path is not caught here.) This also stops a transient timeout from
    # flipping a host to DIRECT and manufacturing an INCONSISTENT --baseline
    # regression against a clean prior run. EXCEPTION: a demonstrated block page
    # (a WAF filtered us) still proves PROTECTED even alongside a later error —
    # don't let a flaky GET erase a --verify confirmation.
    if state == ATT.STATE_ERROR or result.get("error"):
        if block_vendor:
            out["exposure"] = PROTECTED
            out["edge"] = block_vendor
            out["reason"] = (f"{block_vendor} returned its own block page — a WAF "
                             f"filtered the probe (the host otherwise errored)")
            out["confirmed_by"] = f"block-page ({block_src})"
            return out
        out["reason"] = (f"host did not respond ({result.get('error') or 'error'}); "
                         "exposure cannot be assessed")
        return out

    # No edge recognised -> DIRECT, unless something says otherwise. A WAF that
    # is passively silent (FortiWeb/AWS-WAF — the reason --verify exists) still
    # answers with its block page: a WAF demonstrably filtered the request. The
    # wording stays neutral between a fronting appliance and a host-resident WAF
    # (wordfence/imunify360/…): "filtering this host" is true of both, where
    # "the edge is inline" would over-claim a network edge the plugin isn't.
    if state == ATT.STATE_UNKNOWN or att.get("role") == "origin":
        if block_vendor:
            out["exposure"] = PROTECTED
            out["edge"] = block_vendor
            out["reason"] = (f"{block_vendor} returned its own block page — a WAF is "
                             f"filtering this host (passively silent otherwise)")
            out["confirmed_by"] = f"block-page ({block_src})"
            return out
        # UNKNOWN can also mean "edge evidence was seen but does not settle on a
        # vendor". That is not "no edge", so it must never read as DIRECT.
        claimed = att.get("header_mismatch")
        if claimed:
            if elsewhere:
                out["exposure"] = EDGE_UNVERIFIED
                out["reason"] = _redirect_reason(claimed, elsewhere)
            elif _looks_like_origin(result):
                out["exposure"] = ORIGIN_EXPOSED
                out["reason"] = (f"{claimed} is claimed only by a label any server can send, but the "
                                 f"address is a raw origin — the edge may be bypassable")
            else:
                out["exposure"] = EDGE_UNVERIFIED
                out["reason"] = (f"a header claims {claimed}, but the IP is outside its "
                                 f"published ranges — cannot be confirmed")
            return out
        weak = [c.get("vendor") for c in (att.get("candidates") or []) if c.get("vendor")]
        if state == ATT.STATE_UNKNOWN and weak:
            out["exposure"] = EDGE_UNVERIFIED
            out["reason"] = ("only weak evidence for an edge (" + ", ".join(weak)
                             + "), too close to separate")
            return out
        codes = filter_codes(result)
        if codes:
            # Protection was seen but not placed: it may be in front of the host, on
            # it, or the application. So neither PROTECTED nor DIRECT.
            out["exposure"] = EDGE_UNVERIFIED
            out["edge"] = None
            out["reason"] = (f"something probably filters requests ({codes[0]} for an ordinary "
                             f"one, {codes[1]} for the --verify one), but what it is, and whether "
                             "it is in front of this host, is not known")
            return out
        out["exposure"] = DIRECT
        out["reason"] = _direct_reason(result)
        return out

    vendor = att.get("vendor")
    if not vendor:
        # A demonstrated (non-interception) block page resolves the ambiguity: the
        # vendor that served its OWN refusal page is the inline edge (a WAF filtered
        # the probe), so the host is PROTECTED. The ERROR and UNKNOWN branches above
        # reconcile block_vendor exactly the same way; the AMBIGUOUS branch must too,
        # or an identical block page reads PROTECTED under UNKNOWN but EDGE_UNVERIFIED
        # under AMBIGUOUS.
        if block_vendor:
            out["exposure"] = PROTECTED
            out["edge"] = block_vendor
            out["reason"] = (f"{block_vendor} returned its own block page — a WAF "
                             f"filtered the probe (the edge was otherwise ambiguous)")
            out["confirmed_by"] = f"block-page ({block_src})"
            return out
        # AMBIGUOUS: two or more edge candidates too close to separate, so there
        # is no single edge whose range to check — EDGE_UNVERIFIED. Name the
        # rivals; never render "None has no published ranges".
        cands = [c.get("vendor") for c in (att.get("candidates") or []) if c.get("vendor")]
        out["exposure"] = EDGE_UNVERIFIED
        out["reason"] = (
            "edge is ambiguous between " + " and ".join(cands)
            + "; no single candidate to confirm against its published IP range"
            if cands else
            "edge could not be resolved to a single candidate to confirm")
        return out

    inrange = _ip_in_edge_range(result, vendor)
    if inrange is True:
        out["exposure"] = PROTECTED
        out["reason"] = f"resolved IP is inside {vendor}'s published edge range"
        # The edge is real, but a raw-origin IP may share the same A-record and
        # bypass it. Surface that as an origin candidate (critical callout /
        # SARIF finding); the host stays PROTECTED (the edge genuinely IS inline
        # for its own IP), so the headline is honest and the leak is still loud.
        rr = _rrset_origin(result, vendor)
        if rr:
            out["origin_candidates"] = [rr]
            out["reason"] += ("; but another IP in this A-record is a raw origin "
                              "outside it — a direct bypass")
        return out

    # The edge returned its OWN block page: decisive proof it is inline, even
    # when the IP is outside (or the vendor has no) published ranges. This also
    # prevents a false ORIGIN_EXPOSED — the traffic passed THROUGH the edge to
    # this IP. A block page from a DIFFERENT vendor is a conflict and does not
    # confirm (see _vendor_corresponds), so a real exposure is never masked.
    if _block_confirms_edge(result, att):
        out["exposure"] = PROTECTED
        detail = f" ({block_vendor})" if block_vendor and block_vendor != vendor else ""
        out["reason"] = f"{vendor} returned its own block page{detail} — proven inline"
        out["confirmed_by"] = f"block-page ({block_src})"
        return out

    # The platform's OWN range could not place the IP, but a carrier edge it
    # runs_on IS netblock-confirmed on the resolved address: the platform is
    # genuinely fronted by that carrier (Netlify/Vercel/GitHub-Pages on AWS
    # Global Accelerator / Fastly), so PROTECTED — using the HARD netblock
    # evidence already recorded in `related` rather than discarding it. Placed
    # BEFORE the ORIGIN_EXPOSED check so a provably in-range carrier IP can never
    # be mis-accused as an exposed origin.
    carrier = _carrier_edge(result, att)
    if carrier:
        out["exposure"] = PROTECTED
        out["reason"] = (f"resolved IP is inside {carrier}'s published edge range — "
                         f"the carrier {vendor} runs on; protected by the carrier edge")
        out["confirmed_by"] = f"carrier netblock ({carrier})"
        return out

    # Edge named but the IP is NOT in its range (or the vendor has no ranges).
    # A certificate that does NOT cover the scanned host (cert_mismatch, set by
    # probe_one) is a default/stale/wrong cert — NOT proof the edge is inline for
    # THIS host — so it must not count as HARD evidence that suppresses the
    # exposed-origin check. Without this, a raw origin presenting any vendor's
    # non-covering cert is quietly downgraded from ORIGIN_EXPOSED to
    # EDGE_UNVERIFIED, masking a real bypass. (A cert that DOES cover the host,
    # e.g. a Cloudflare BYOIP edge outside the published range, keeps its HARD
    # weight and is not dragged to ORIGIN_EXPOSED — trap #10.)
    basis = set(att.get("basis") or [])
    if result.get("cert_mismatch"):
        basis.discard("cert")
    hard = bool(ATT.HARD_CATEGORIES & basis)
    # Every sign of the edge came from the host the redirect led to, so there is
    # no claim about this address to call spoofed. An apex that only redirects to
    # a protected www is the usual case.
    if elsewhere and only_http(att):
        if block_vendor:            # provoked here by --verify: this host's own WAF
            out["exposure"] = PROTECTED
            out["edge"] = block_vendor
            out["reason"] = f"{block_vendor} returned its own block page for this host"
            out["confirmed_by"] = f"block-page ({block_src})"
            return out
        out["exposure"] = EDGE_UNVERIFIED
        out["reason"] = _redirect_reason(vendor, elsewhere)
        return out
    # A CDN's own per-request headers or cookies mean the request went THROUGH it.
    # Going around it would not show them. So the address passes requests on to the
    # CDN (a load balancer or proxy in front of it), which is no bypass. A fixed
    # label such as `server:` shows no such thing.
    exposed = inrange is False and not hard and _looks_like_origin(result)
    if exposed and _handled_by(result, vendor):
        out["exposure"] = EDGE_UNVERIFIED
        out["reason"] = (f"{vendor} handled this request, but the address is not known to be "
                         f"{vendor}'s; something else may be in front of it")
        return out
    if exposed:
        out["exposure"] = ORIGIN_EXPOSED
        why = ("the presented certificate does not cover this host"
               if result.get("cert_mismatch") and "cert" in (att.get("basis") or [])
               else f"{vendor} is claimed only by a label any server can send")
        out["reason"] = (f"{why}, but the address is a raw origin — the edge may be bypassable")
        return out

    out["exposure"] = EDGE_UNVERIFIED
    if inrange is None:
        _fam = _range_family_gap(result, vendor)
        if _fam:
            out["reason"] = (f"{vendor} publishes no {_fam} ranges, so this {_fam}-only "
                             f"address cannot be confirmed as its edge")
        else:
            out["reason"] = f"{vendor} has no published ranges to confirm the IP is the edge"
    else:
        out["reason"] = f"IP is outside {vendor}'s known ranges, but the claim is not clearly spoofable"
    return out


def sibling_names(result: dict) -> list[str]:
    """Other hostnames the certificate already vouched for — extra attack
    surface discovered passively, with no probing. Wildcards kept as-is."""
    cert = (result.get("tls") or {}).get("cert") or result.get("cert") or {}
    san = cert.get("san")
    names = san if isinstance(san, list) else str(san or "").replace(" ", "").split(",")
    host = (result.get("host") or "").lower()
    seen, out = set(), []
    for n in names:
        n = n.strip().lower().lstrip("*.")
        if n and n != host and n not in seen:
            seen.add(n)
            out.append(n)
    return out


# States ordered by how much they should draw a human's eye.
ORDER = {ORIGIN_EXPOSED: 0, EDGE_UNVERIFIED: 1, DIRECT: 2, PROTECTED: 3, UNKNOWN: 4}

# Second-level-domain markers that signal a two-level public suffix (co.uk,
# gov.br, edu.sg, com.au, ne.jp, …) without a full public-suffix list — a static
# table, not third-party data. When the second-to-last label is one of these the
# registrable domain needs three labels, so unrelated organisations under the
# same ccTLD suffix are never collapsed into one group. Grouping errs toward
# splitting (never accusing) rather than merging.
_SLD_MARKERS = frozenset((
    "co", "com", "net", "org", "gov", "edu", "ac", "or", "go", "ne", "mil",
    "gob", "govt", "gen", "sch", "nic", "res", "web", "biz", "info", "gouv",
))

# Suffixes under which each name is a SEPARATE registrant or tenant, so they
# must never become a shared group key — otherwise unrelated organisations
# (different banks under India's bank.in registry, different ministries under a
# government suffix, different tenants on a hosting platform) would be called
# each other's "siblings". A curated set, NOT a full public-suffix list: it
# covers the registry, government/geographic and multi-tenant suffixes a marker
# rule cannot infer. Because it is curated, a sibling under an unusual
# multi-level suffix not listed here can still be over-included — see
# registrable_domain's note. The structural rules above handle generic ccTLDs.
_GOV_GEO_SUFFIX = frozenset(
    # Canada: federal + every provincial second level
    [f"{p}.ca" for p in ("gc", "nl", "ns", "pe", "nb", "qc", "on", "mb",
                          "sk", "ab", "bc", "nt", "nu", "yk")]
    # Austria: government and the common second levels
    + ["gv.at", "co.at", "or.at", "ac.at", "priv.at"]
    # Japan: the 47 geographic (prefecture) second levels
    + [f"{p}.jp" for p in (
        "hokkaido", "aomori", "iwate", "miyagi", "akita", "yamagata",
        "fukushima", "ibaraki", "tochigi", "gunma", "saitama", "chiba",
        "tokyo", "kanagawa", "niigata", "toyama", "ishikawa", "fukui",
        "yamanashi", "nagano", "gifu", "shizuoka", "aichi", "mie", "shiga",
        "kyoto", "osaka", "hyogo", "nara", "wakayama", "tottori", "shimane",
        "okayama", "hiroshima", "yamaguchi", "tokushima", "kagawa", "ehime",
        "kochi", "fukuoka", "saga", "nagasaki", "kumamoto", "oita",
        "miyazaki", "kagoshima", "okinawa")]
)
_SHARED_SUFFIX = frozenset((
    "bank.in", "ltd.uk", "plc.uk",
    "s3.amazonaws.com", "herokuapp.com", "herokudns.com", "azurewebsites.net",
    "azurefd.net", "cloudfront.net", "trafficmanager.net", "elb.amazonaws.com",
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "web.app",
    "firebaseapp.com", "netlify.app", "vercel.app", "onrender.com",
    "up.railway.app", "fly.dev", "myshopify.com", "wixsite.com", "webflow.io",
    "pantheonsite.io", "wpengine.com", "cdn.hstgr.net",
)) | _GOV_GEO_SUFFIX


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain (example.co.uk, not www.example.co.uk).

    Falls toward keeping hosts separate: a bare public suffix, or a registry /
    government / multi-tenant suffix in ``_SHARED_SUFFIX``, never becomes a group
    key — so unrelated orgs under gov.br / edu.sg / bank.in / gc.ca / a hosting
    platform are not merged.

    This is a curated heuristic, **not** a full public-suffix list. It covers the
    commercial and the common government/geographic multi-level suffixes, but a
    host under an unusual multi-level suffix not in the tables could still share
    a key with a formally distinct registrant. Callers that act on the result
    (``find_origin_candidates`` resolves same-key siblings) must treat it as a
    lead to verify, never a guarantee of common ownership.
    """
    # An IP literal is ALWAYS its own group. 104.18.0.1 and 45.33.0.1 are not
    # siblings just because both end ".0.1"; the two-label fallback below would
    # otherwise key them both on "0.1" and let one mark the other INCONSISTENT.
    bare = (host or "").strip().strip("[]").split("%")[0]
    try:
        ipaddress.ip_address(bare)
        return host or ""
    except ValueError:
        pass

    labels = (host or "").lower().strip(".").split(".")
    if len(labels) < 2:
        return host or ""
    for n in range(2, min(len(labels), 4) + 1):
        if ".".join(labels[-n:]) in _SHARED_SUFFIX:
            return host or ""        # each host is its own group; never a sibling
    if len(labels) >= 3 and labels[-2] in _SLD_MARKERS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def annotate(results: list[dict]) -> None:
    """Attach ``exposure`` to each result, then add cross-host context.

    A host is INCONSISTENT when a sibling under the same registrable domain is
    protected while this one has no recognised edge, or is exposed — a real gap a
    single-host view cannot see.

    Safe to call again after an exposure state changed: the cross-host flags are
    rebuilt, so a host that stopped being PROTECTED stops being named as one.
    """
    groups: dict[str, list[dict]] = {}
    for r in results:
        a = r.get("exposure") or assess(r)
        r["exposure"] = a
        a.pop("inconsistent", None)
        a.pop("protected_siblings", None)
        groups.setdefault(registrable_domain(r.get("host", "")), []).append(r)
    for domain, members in groups.items():
        states = {m["exposure"]["exposure"] for m in members}
        if PROTECTED in states:
            for m in members:
                if (m["exposure"]["exposure"] in (ORIGIN_EXPOSED, DIRECT)
                        or (m["exposure"]["exposure"] == EDGE_UNVERIFIED
                            and filter_is_all_we_know(m))):
                    m["exposure"]["inconsistent"] = True
                    prot = [p["host"] for p in members
                            if p["exposure"]["exposure"] == PROTECTED][:3]
                    m["exposure"]["protected_siblings"] = prot


def summary(results: list[dict]) -> dict:
    """Counts per exposure state across a result set."""
    out: dict[str, int] = {}
    for r in results:
        s = (r.get("exposure") or {}).get("exposure", UNKNOWN)
        out[s] = out.get(s, 0) + 1
    return out


# --- passive origin discovery via certificate SANs --------------------------
#
# A CDN-fronted host's certificate often lists sibling names in its SAN. Some
# of those may resolve straight to a raw origin (outside every edge range, with
# an origin PTR) — a WAF-bypass lead. Found passively from the cert already
# fetched plus ordinary DNS of the SAN names; the SAN hosts are never fetched
# unless --check-origin is set (see origincheck.py).
# Competitors (CloudFlair, CloudFail) get this actively from Censys/Shodan.

import re as _re

_MAX_SIBLING_LOOKUPS = 10
# a conservative hostname shape, to never feed a hostile cert string to DNS
_HOSTNAME_RE = _re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$")


def _ip_in_any_edge_range(addr) -> bool:
    """True when an address is inside ANY CDN/WAF vendor's published range.

    A SAN sibling behind a *different* CDN is protected elsewhere, not a raw
    origin — so membership is checked against every vendor, not just the host's.
    """
    from w4f.vendors import VENDORS, vendor_nets
    for name, rules in VENDORS.items():
        # an origin's published range (a cloud provider's) is where bypasses
        # LIVE, so being inside one is never a sign of an edge
        if not rules.get("nets") or rules.get("deployment") == "origin":
            continue
        for net in vendor_nets(name):
            if addr.version == net.version and addr in net:
                return True
    return False


def resolvable_siblings(result: dict) -> list[str]:
    """SAN names worth resolving for origin leads: under the target's own
    registrable domain, not wildcards, validly shaped, deduped, capped, sorted.

    The same-registrable-domain filter is the load-bearing guard: a shared CDN
    certificate lists many unrelated customers, and resolving (or reporting)
    those would both manufacture false exposure and leak a third party's origin.
    """
    cert = (result.get("tls") or {}).get("cert") or result.get("cert") or {}
    san = cert.get("san")
    raw = san if isinstance(san, list) else str(san or "").replace(" ", "").split(",")
    host = (result.get("host") or "").lower().strip(".")
    target_dom = registrable_domain(host)
    out = []
    for n in raw:
        n = str(n).strip().lower().rstrip(".")
        if not n or n.startswith("*.") or "*" in n:   # skip wildcards
            continue
        if n == host or n in out:
            continue
        if not _HOSTNAME_RE.match(n):
            continue
        if registrable_domain(n) != target_dom:       # only the target's own names
            continue
        out.append(n)
    return sorted(out)[:_MAX_SIBLING_LOOKUPS]


def origin_candidate(name: str, ips, ptrs, ptr_by_ip=None) -> dict | None:
    """Pure gate: is this resolved SAN sibling a raw-origin bypass lead?

    Fires only when the name resolves to one or more addresses outside EVERY
    known edge range that are ALSO raw origins — either a reverse-DNS raw-hosting
    origin suffix OR an address inside an origin provider's published range (a
    cloud like OCI that sets no PTR). "A different IP" alone never qualifies — the
    same standard (outside range AND raw origin) that gates ORIGIN_EXPOSED.

    When per-IP reverse DNS (``ptr_by_ip``) is supplied, each out-of-range
    address is judged on ITS OWN PTR, so only the genuine origin addresses are
    reported. Without it the finding is name-level (older ``scanner.resolve``
    results, or when no per-IP PTR was collected): the origin PTR is attributed to the name and
    every out-of-range address is reported for the human to disambiguate. For
    IPv6 this PTR requirement is load-bearing: edge IPv6 coverage is thin, so an
    out-of-table IPv6 counts as "outside range", and only the origin PTR
    separates a real origin from a CDN whose v6 range w4f simply lacks (a CDN
    edge never has a hosting PTR).
    """
    parsed = []
    for ip in ips or []:
        try:
            parsed.append(ipaddress.ip_address(ip))
        except ValueError:
            pass
    outside = [str(a) for a in parsed if not _ip_in_any_edge_range(a)]
    origins = _origin_ips(outside, ptrs, ptr_by_ip)
    if origins:
        return {"name": name, "ips": origins,
                "why": "SAN sibling resolves outside any known edge range to a raw "
                       "hosting origin (reverse DNS or an origin provider's range)"}
    return None


def find_origin_candidates(results: list[dict], resolve, *, max_workers: int = 8) -> None:
    """Sweep pass: resolve same-domain SAN siblings and record raw-origin leads.

    ``resolve`` is injected (``scanner.resolve``) so this module does no I/O of
    its own and stays testable without network. Each unique name is resolved at
    most once across the whole sweep. Writes ``exposure.origin_candidates`` on
    each host that has any; never changes the host's own exposure state.
    """
    import concurrent.futures as _cf

    wanted: dict[str, list[dict]] = {}          # name -> the results that want it
    for r in results:
        # an intercepted host's cert may be the middlebox's, not the target's —
        # its SANs are not the target's siblings
        if r.get("interception"):
            continue
        # no edge recognised, so nothing to find a way around
        if ((r.get("exposure") or assess(r)).get("exposure") == DIRECT
                or filter_is_all_we_know(r)):
            continue
        for name in resolvable_siblings(r):
            wanted.setdefault(name, []).append(r)
    if not wanted:
        return

    def _lookup(name: str):
        try:
            d = resolve(name) or {}
            return name, d.get("ips") or [], d.get("ptr") or [], d.get("ptr_by_ip") or {}
        except Exception:
            return name, [], [], {}

    resolved: dict[str, dict | None] = {}
    with _cf.ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(wanted)))) as ex:
        for name, ips, ptrs, ptr_by_ip in ex.map(_lookup, list(wanted)):
            resolved[name] = origin_candidate(name, ips, ptrs, ptr_by_ip)

    for name, cand in resolved.items():
        if not cand:
            continue
        for r in wanted[name]:
            exp = r.setdefault("exposure", assess(r))
            own = {str(ip) for ip in _ips(r)}
            # The address already scanned, not a hidden one. Beside an address of the
            # edge it is still a way around it.
            beside = any(_ip_in_any_edge_range(ip) for ip in _ips(r))
            if not beside and all(ip in own for ip in cand["ips"]):
                continue
            exp.setdefault("origin_candidates", [])
            if cand not in exp["origin_candidates"]:
                exp["origin_candidates"].append(cand)


__all__ = [
    "PROTECTED", "ORIGIN_EXPOSED", "EDGE_UNVERIFIED", "DIRECT", "UNKNOWN", "ORDER",
    "assess", "annotate", "summary", "sibling_names", "registrable_domain",
    "resolvable_siblings", "origin_candidate", "find_origin_candidates",
]
