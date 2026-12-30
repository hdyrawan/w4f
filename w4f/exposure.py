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
specific (the edge claim rests on a spoofable header AND the address is
demonstrably a raw origin). Everything weaker is reported as UNVERIFIED,
never as a false accusation.

Known limitation: a hosting platform whose identity is only an HTTP header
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
DIRECT = "DIRECT"                  # no edge recognised: the host is reached directly
UNKNOWN = "UNKNOWN"                # not enough to say (no IP, error, interception)

# Reverse-DNS suffixes that mark an address as a raw compute/hosting origin
# rather than a CDN/WAF edge. Hostname-free, vendor-infrastructure only.
_ORIGIN_PTR = (
    "compute.amazonaws.com", "compute-1.amazonaws.com", "your-server.de",
    "secureserver.net", "ovh.net", "ovh.ca", "vultrusercontent.com",
    "googleusercontent.com", "cloudwaysapps.com", "contabo.net",
    "clients.your-server.de", "static.hetzner.com", "linodeusercontent.com",
    "digitalocean.com", "linode.com", "members.linode.com",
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


def _looks_like_origin(result: dict) -> bool:
    """The address is a raw compute/hosting origin: an origin-role signature
    matched it, or a PTR carries a known hosting suffix."""
    for m in result.get("verdict") or []:
        if ATT.role_of(m) == "origin" and (m.get("categories") or []):
            # an origin server/stack was positively fingerprinted
            if set(m["categories"]) & {"netblock", "ptr", "cname"}:
                return True
    for p in result.get("ptr") or []:
        p = p.lower().rstrip(".")
        if any(p == s or p.endswith("." + s) for s in _ORIGIN_PTR):
            return True
    return False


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

    # No edge recognised -> the host is reached directly (it IS an origin).
    if state in (ATT.STATE_UNKNOWN, ATT.STATE_ERROR) or att.get("role") == "origin":
        out["exposure"] = DIRECT
        out["reason"] = "no CDN/WAF edge recognised; traffic reaches the host directly"
        return out

    vendor = att.get("vendor")
    inrange = _ip_in_edge_range(result, vendor)
    if inrange is True:
        out["exposure"] = PROTECTED
        out["reason"] = f"resolved IP is inside {vendor}'s published edge range"
        return out

    # Edge named but the IP is NOT in its range (or the vendor has no ranges).
    hard = bool(ATT.HARD_CATEGORIES & set(att.get("basis") or []))
    if inrange is False and not hard and _looks_like_origin(result):
        out["exposure"] = ORIGIN_EXPOSED
        out["reason"] = (f"{vendor} is claimed only by a spoofable header/cookie, but the "
                         f"address is a raw origin — the edge may be bypassable")
        return out

    out["exposure"] = EDGE_UNVERIFIED
    if inrange is None:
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
# (different banks under India's bank.in registry, different tenants on a
# hosting platform) would be called each other's "siblings". A curated set, not
# a public-suffix list; it only needs the multi-tenant suffixes a marker rule
# cannot infer. The structural rules above handle the generic ccTLD cases.
_SHARED_SUFFIX = frozenset((
    "bank.in", "ltd.uk", "plc.uk",
    "s3.amazonaws.com", "herokuapp.com", "herokudns.com", "azurewebsites.net",
    "azurefd.net", "cloudfront.net", "trafficmanager.net", "elb.amazonaws.com",
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "web.app",
    "firebaseapp.com", "netlify.app", "vercel.app", "onrender.com",
    "up.railway.app", "fly.dev", "myshopify.com", "wixsite.com", "webflow.io",
    "pantheonsite.io", "wpengine.com", "cdn.hstgr.net",
))


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain (example.co.uk, not www.example.co.uk).

    Falls toward keeping hosts separate: a bare public suffix, or a multi-tenant
    suffix in ``_SHARED_SUFFIX``, never becomes a group key — so unrelated orgs
    under gov.br / edu.sg / bank.in / a hosting platform are not merged.
    """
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
    protected while this one is reachable directly or exposed — a real gap a
    single-host view cannot see.
    """
    groups: dict[str, list[dict]] = {}
    for r in results:
        a = r.get("exposure") or assess(r)
        r["exposure"] = a
        groups.setdefault(registrable_domain(r.get("host", "")), []).append(r)
    for domain, members in groups.items():
        states = {m["exposure"]["exposure"] for m in members}
        if PROTECTED in states and (states & {ORIGIN_EXPOSED, DIRECT}):
            for m in members:
                if m["exposure"]["exposure"] in (ORIGIN_EXPOSED, DIRECT):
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
