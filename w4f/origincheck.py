"""Origin check (``--check-origin``): does an origin answer without its edge?

For site owners. Each origin the operator declared, plus a few addresses found
in the target's own DNS, gets one ordinary GET with the target's own SNI and
Host. The answer is compared with one reference GET sent through the edge.

Two wrong answers would do harm: "refused" for an origin that is open, and
"serves-site" for one that is not. So both need positive evidence, and
everything that falls short is ``unproven``. ``refused`` and ``unreachable``
describe what this scanner saw from where it runs. They never mean "locked".

No socket is opened here. ``run()`` is given the fetcher, the resolver and the
egress control, so every decision can be tested without a network.
"""

from __future__ import annotations

import concurrent.futures as _cf
import ipaddress
import re
import threading
from typing import NamedTuple
from urllib.parse import urljoin, urlsplit

from w4f import attribution as ATT
from w4f import exposure as EXP
from w4f.scanner import (_BLOCKING_STATUS, _PUBLIC_CA_MARKERS, _embedded_ipv4,
                         _is_internal_literal,
                         cert_covers_host, detect_interception, fingerprint, host_header,
                         match_block_page, pin_trust_warning, sanitize_text, valid_port,
                         wire_host)

SERVES_SITE = "serves-site"    # the address served this site directly
REFUSED = "refused"            # reached, and rejected what the edge path accepted
UNREACHABLE = "unreachable"    # TCP refused or timed out, from this vantage
EDGE = "edge"                  # the attributed edge itself, so not a bypass
UNPROVEN = "unproven"          # contacted, but the evidence does not settle it
SKIPPED = "skipped"            # not contacted

# Worst first, for anything that has to reduce a host to one state.
STATE_ORDER = (SERVES_SITE, UNPROVEN, EDGE, SKIPPED, UNREACHABLE, REFUSED)
# The only states that count as a declared origin keeping its door shut.
SETTLED = frozenset({REFUSED, UNREACHABLE})

MAX_DECLARED_PER_HOST = 16
MAX_ADDRESSES = 4              # per declared hostname, and per host for discovered

# Below this a body is as likely a stock server page as the site, and two
# servers of the same kind serve the same stock page.
MIN_DISTINCT_BODY = 1024
SHINGLE_TOKENS = 5
MIN_SHINGLES = 50
MIN_CONTAINMENT = 0.9
MIN_SIZE_RATIO = 0.5

# Products that sit in front of an app but belong to the origin side. They are
# `deployment: cloud` in the table, so without this an origin load balancer
# would read as somebody's edge.
_ORIGIN_SIDE = frozenset({"aws-elb", "azure-appgw", "aws-app-runner", "google-cloud-run",
                          "apigee", "azure-api-management"})

_REFUSAL_STATUS = frozenset({401, 403, 421})
_NOT_A_REFERENCE = (frozenset({400, 401, 403, 407, 421, 429})
                    | {int(s) for s in _BLOCKING_STATUS})
_NGINX_NO_CLIENT_CERT = b"no required ssl certificate was sent"


# --- declarations -------------------------------------------------------------

class KnownOrigin(NamedTuple):
    """One ``HOST[:PORT]=ADDR[:PORT]`` declaration, normalised."""
    host: str
    port: int
    addr: str                  # IP literal or hostname
    addr_port: int


class DeclarationError(ValueError):
    """A declaration that cannot be used.

    ``problem`` never quotes the input. The full message does, which is right
    for something typed on the command line but not for a line of a file that
    exists to keep origin addresses out of logs. ``origin`` is set when the
    declaration was readable but one too many."""

    def __init__(self, problem: str, text: str, origin: KnownOrigin | None = None):
        super().__init__(f"{problem}: {sanitize_text(text)[:80]!r}")
        self.problem, self.origin = problem, origin


_LABEL_RE = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")


def _canonical_ip(text: str) -> str | None:
    """Canonical IP text, or None. An IPv4-mapped address becomes the IPv4 one
    it connects to, so range checks see the address actually reached."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def normalise_target(host: str, port: int = 443) -> tuple[str, int]:
    """The key a declaration and a scanned target are matched on."""
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    return _canonical_ip(h) or h, port


def _endpoint(text: str, default_port: int) -> tuple[str, int]:
    """Strict ``NAME[:PORT]``, ``V4[:PORT]``, ``V6`` or ``[V6][:PORT]``.

    split_hostport() is lenient by contract (a bad port falls back to the
    default). Here that would quietly check a different service."""
    t = text.strip()
    port_s = None
    if t.startswith("["):
        name, closed, rest = t[1:].partition("]")
        if not closed or ":" not in name or (rest and not rest.startswith(":")):
            raise DeclarationError("malformed address", text)
        port_s = rest[1:] if rest else None
    elif t.count(":") == 1:
        name, _, port_s = t.partition(":")
    else:
        name = t
    if port_s is not None and not valid_port(port_s):
        raise DeclarationError("invalid port", text)
    port = int(port_s) if port_s is not None else default_port
    ip = None if "%" in name else _canonical_ip(name)
    if ip:
        return ip, port
    name = name.lower().rstrip(".")
    try:
        ascii_name = name if name.isascii() else name.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_name = ""
    labels = ascii_name.split(".")
    # A numeric last label is never a hostname: the socket layer would read
    # "127.1" or "0x7f.1" as an IPv4 address.
    if (len(ascii_name) > 253 or not all(_LABEL_RE.fullmatch(x) for x in labels)
            or re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1])):
        raise DeclarationError("malformed host or address", text)
    return name, port


def _declaration(host_text: str, addr_text: str) -> KnownOrigin:
    host, port = _endpoint(host_text, 443)
    addr, addr_port = _endpoint(addr_text, port)
    return KnownOrigin(host, port, addr, addr_port)


def parse_known_origin(text: str) -> KnownOrigin:
    """Parse one ``--known-origin`` value. ValueError carries a one-line reason."""
    host, sep, addr = text.partition("=")
    if not sep or not host.strip() or not addr.strip():
        raise DeclarationError("expected HOST[:PORT]=ADDR[:PORT]", text)
    return _declaration(host, addr)


def parse_known_origins(text: str) -> list[tuple[int, KnownOrigin]]:
    """Parse the ``--known-origins`` file format: ``HOST[:PORT] ADDR[:PORT]``.

    Returns (line number, declaration) pairs, so that a later error can point at
    a line. ValueError names the line and the problem, never the content."""
    out = []
    for number, raw in enumerate(text.lstrip("\ufeff").split("\n"), 1):
        fields = re.sub(r"(?:^|\s)#.*", "", raw.rstrip("\r")).split()
        if not fields:
            continue
        try:
            if len(fields) != 2:
                raise DeclarationError("expected HOST[:PORT] ADDR[:PORT]", raw)
            out.append((number, _declaration(*fields)))
        except DeclarationError as e:
            raise ValueError(f"line {number}: {e.problem}") from None
    return out


def merge_known_origins(*groups) -> list[KnownOrigin]:
    """Join declarations, drop repeats, and enforce the per-host limit."""
    out = list(dict.fromkeys(d for group in groups for d in group))
    counts: dict[str, int] = {}
    for d in out:
        counts[d.host] = counts.get(d.host, 0) + 1
        if counts[d.host] > MAX_DECLARED_PER_HOST:
            raise DeclarationError(
                f"more than {MAX_DECLARED_PER_HOST} known origins for one host", d.host, d)
    return out


def undeclared_targets(declared, targets) -> list[KnownOrigin]:
    """Declarations whose host is not among ``targets``, (host, port) pairs."""
    known = {normalise_target(h, p) for h, p in targets}
    return [d for d in declared if (d.host, d.port) not in known]


def _declared_for(result: dict, declared) -> list[KnownOrigin]:
    key = normalise_target(result.get("host") or "", result.get("port") or 443)
    return [d for d in declared if (d.host, d.port) == key]


def unlocked_origins(declared, results) -> list[dict]:
    """Declared origins NOT shown to be refused or unreachable.

    What ``origin-unlocked`` gates on. It starts from what was declared, not
    from what was recorded, so an origin whose check is missing for any reason
    (host never scanned, name did not resolve, checker failed) is listed.
    Returns ``[{"origin": KnownOrigin, "state": ..., "address": ...}]`` with the
    worst state found, or state None when nothing was recorded.
    """
    out = []
    for d in declared:
        matching = [r for r in results if isinstance(r, dict) and _declared_for(r, [d])]
        found: list = []
        for r in matching:
            exposure = r.get("exposure")
            recorded = exposure.get("origin_checks") if isinstance(exposure, dict) else None
            mine = [c for c in (recorded if isinstance(recorded, list) else [])
                    if isinstance(c, dict) and c.get("source") == "declared"
                    and c.get("declared_as") == d.addr and c.get("port") == d.addr_port]
            found += mine or [{}]
        bad = [c for c in (found or [{}]) if c.get("state") not in SETTLED]
        if bad:
            # no usable state at all is the worst a declared origin can be in
            worst = min(bad, key=lambda c: (STATE_ORDER.index(c["state"])
                                            if c.get("state") in STATE_ORDER else -1))
            out.append({"origin": d, "state": worst.get("state"),
                        "address": worst.get("address")})
    return out


def worst_state(checks) -> str | None:
    """The state that should represent a list of checks, or None for an empty one."""
    states = {c.get("state") for c in checks or ()}
    return next((s for s in STATE_ORDER if s in states), None)


def unsettled_declared(checks) -> list[dict]:
    """Declared origins that neither kept their door shut nor served the site."""
    return [c for c in checks or () if c.get("source") == "declared"
            and c.get("state") not in SETTLED | {SERVES_SITE}]


# --- the edge, and which addresses to check -----------------------------------

def _is_origin_vendor(vendor: str) -> bool:
    return ATT.role_of({"vendor": vendor}) == "origin"


def edge_vendors(result: dict, drop=frozenset()) -> list[str]:
    """Every vendor that could be this host's edge, the attributed one first.

    Wider than the headline on purpose. An answer from any of them may be the
    normal path, and calling that a bypass would be a false accusation.
    ``drop`` leaves vendors out, with the networks that only they bring in."""
    from w4f.vendors import VENDORS
    att = result.get("attribution") or {}
    names = [att.get("vendor"), (result.get("exposure") or {}).get("edge")]
    names += [c.get("vendor") for c in att.get("candidates") or []
              if ATT.role_of(c) == "edge"]
    names = [n for n in names if n and n not in drop and not _is_origin_vendor(n)]
    for n in list(names):
        names += [c for c in (VENDORS.get(n) or {}).get("runs_on") or []
                  if not _is_origin_vendor(c)]
    return list(dict.fromkeys(names))


def own_edges(result: dict, reference: dict | None = None) -> list[str]:
    """The edges this host itself is behind, which is what can be bypassed.

    The scan follows redirects, so an edge named only by headers may be the
    redirect target's. ``reference`` was fetched without following any, so an edge
    it names is this host's own, and so is one whose block page --verify provoked."""
    if not EXP._http_from_elsewhere(result):
        return edge_vendors(result)
    att = result.get("attribution") or {}
    foreign = {c.get("vendor") for c in [att, *(att.get("candidates") or [])]
               if EXP.only_http(c)}
    shown = [m["vendor"] for m in _matches(reference) if _is_cloud_edge(m)
             ] if reference and reference.get("address") else []
    block = EXP._own_block(result)
    if block and block.get("vendor"):
        shown.append(block["vendor"])
    shown = [v for v in shown if not _is_origin_vendor(v)]
    return list(dict.fromkeys(shown + edge_vendors(result, foreign - set(shown))))


def _version(addr: str) -> int:
    return ipaddress.ip_address(addr).version


def _reached_ip(addr: str):
    """The address a packet to ``addr`` ends up at. On a NAT64 network the
    edge's IPv4 addresses appear as IPv6 ones, in nobody's published range."""
    ip = ipaddress.ip_address(addr)
    inner = _embedded_ipv4(ip)
    return inner[0] if len(inner) == 1 else ip


def _route(addr: str) -> str:
    """How packets to ``addr`` leave here. One kind working says nothing of another:
    an edge answering through NAT64 does not show that native IPv6 works."""
    dialled, reached = _version(addr), _reached_ip(addr).version
    return f"IPv{dialled}" if dialled == reached else f"IPv{reached} inside IPv{dialled}"


def _edge_range(addr: str, edges) -> str | None:
    """The edge vendor whose published range holds ``addr``, if any."""
    from w4f.vendors import VENDORS, vendor_nets
    ip = _reached_ip(addr)
    names = list(edges)
    for n in edges:                 # an edge's WAF product has no ranges of its own
        parents = (VENDORS.get(n) or {}).get("product_of") or []
        names += [p for p in ([parents] if isinstance(parents, str) else parents)
                  if p not in _ORIGIN_SIDE]
    for n in names:
        if n in VENDORS and any(ip.version == net.version and ip in net
                                for net in vendor_nets(n)):
            return n
    return None


def _by_address(addrs) -> list[str]:
    """Canonical, unique and sorted. Sorted because DNS rotates its answers, and
    the same addresses should be picked on every run."""
    unique = {ip for ip in map(_canonical_ip, map(str, addrs or ())) if ip}
    return sorted(unique, key=lambda a: (ipaddress.ip_address(a).version,
                                         int(ipaddress.ip_address(a))))


def _blocked(result: dict) -> str | None:
    """Why nothing about this host can be checked, or None."""
    if result.get("interception"):
        return "a middlebox on the scanner's path intercepts this host"
    if result.get("pin_caveat"):
        return "the connection to this host may be TLS-inspected"
    if result.get("error"):
        return f"the host itself could not be scanned ({sanitize_text(result['error'])[:120]})"
    if not _by_address(result.get("ips")):
        return "the host has no address"
    return None


def _all_internal(result: dict) -> bool:
    ips = _by_address(result.get("ips"))
    return bool(ips) and all(_is_internal_literal(ip) for ip in ips)


def plan(result: dict, declared, resolve) -> list[dict]:
    """Every address to consider for one host, in checking order.

    An entry that already has a ``state`` is decided and must not be contacted.
    Each declaration yields at least one entry, and nothing over a limit is
    dropped without one. A lookup that failed for one address family adds an
    entry too, because the addresses that did come back may not be all of them.
    ``resolve`` is ``scanner.resolve``.
    """
    edges = edge_vendors(result)
    blocked = _blocked(result)
    internal_ok = _all_internal(result)
    port = result.get("port") or 443
    ptr_by_ip = result.get("ptr_by_ip") or {}
    entries: list[dict] = []

    def lookup(name: str) -> dict:
        try:
            return resolve(name) or {}
        except Exception:
            return {}

    def add(addr: str, addr_port: int, source: str, over_limit: bool,
            ptr_by: dict, **extra) -> bool:
        """Append one entry; True when it is going to be contacted."""
        entry = {"address": addr, "port": addr_port, "source": source, **extra}
        entries.append(entry)
        edge = _edge_range(addr, edges)
        if blocked:
            entry.update(state=SKIPPED, reason=blocked)
        elif edge:
            entry.update(state=EDGE, reason=f"inside {edge}'s published edge range; "
                                            "not contacted")
        elif _is_internal_literal(addr) and not (source == "declared" and internal_ok):
            entry.update(state=SKIPPED, reason=(
                "internal address of a public target" if source == "declared"
                else "internal address found in DNS"))
        elif over_limit:
            entry.update(state=SKIPPED,
                         reason=f"over the limit of {MAX_ADDRESSES} addresses")
        else:
            entry["ptr"] = ptr_by.get(addr) or lookup(addr).get("ptr") or []
            return True
        return False

    def failed_families(found: dict) -> str:
        return ", ".join(f"{q} lookup failed: {sanitize_text(why)}"
                         for q, why in (found.get("family_errors") or {}).items())

    for d in _declared_for(result, declared):
        if _canonical_ip(d.addr):
            add(d.addr, d.addr_port, "declared", False, ptr_by_ip, declared_as=d.addr)
            continue
        found = {} if blocked else lookup(d.addr)
        addrs = _by_address(found.get("ips"))
        if not addrs:
            entries.append({"address": None, "port": d.addr_port, "source": "declared",
                            "declared_as": d.addr, "state": SKIPPED,
                            "reason": blocked or "the declared name did not resolve"})
        contacted = 0
        for a in addrs:
            contacted += add(a, d.addr_port, "declared", contacted >= MAX_ADDRESSES,
                             found.get("ptr_by_ip") or {}, declared_as=d.addr)
        if addrs and failed_families(found):
            entries.append({"address": None, "port": d.addr_port, "source": "declared",
                            "declared_as": d.addr, "state": SKIPPED,
                            "reason": "an address of the declared name may be missing "
                                      f"({failed_families(found)})"})

    discovered: list[tuple[str, str, dict]] = []
    candidates = (result.get("exposure") or {}).get("origin_candidates") or []
    own = _by_address(result.get("ips"))
    incomplete = failed_families(result.get("resolved") or {})
    if incomplete and own:
        # Nobody declared this address, so it is reported but gates nothing.
        entries.append({"address": None, "port": port, "source": "rrset",
                        "name": result.get("host"), "state": SKIPPED,
                        "reason": f"an address of the target may be missing ({incomplete})"})
    for c in candidates:
        if c.get("via") == "rrset":
            discovered += [(a, "rrset", {}) for a in _by_address(c.get("ips"))]
    if any(_edge_range(a, edges) for a in own):
        discovered += [(a, "rrset-unconfirmed", {}) for a in own
                       if not EXP._ip_in_any_edge_range(_reached_ip(a))]
    for c in candidates:
        if c.get("via") != "rrset":
            discovered += [(a, "san", {"name": c.get("name")})
                           for a in _by_address(c.get("ips"))]
    seen = {(e["address"], e["port"]) for e in entries}
    contacted = 0
    for addr, source, extra in discovered:
        if (addr, port) in seen:
            continue
        seen.add((addr, port))
        contacted += add(addr, port, source, contacted >= MAX_ADDRESSES, ptr_by_ip, **extra)
    return entries


def _reference_address(result: dict, entries) -> str:
    """Where to send the reference GET: the edge, if its address can be told.

    A mixed A-record would otherwise let an origin be compared with itself. If
    everything to be contacted is in one address family, a reference in that
    family also shows that this family works from here."""
    edges = edge_vendors(result)
    internal_ok = _all_internal(result)
    checked = {(e["address"], e["port"]) for e in entries}
    versions = {_version(e["address"]) for e in entries if "state" not in e}
    port = result.get("port") or 443
    usable = [a for a in _by_address(result.get("ips"))
              if internal_ok or not _is_internal_literal(a)]
    return min(usable, key=lambda a: (not _edge_range(a, edges), (a, port) in checked,
                                      versions != {_version(a)}))


# --- comparing two responses --------------------------------------------------

def _shingles(body: bytes) -> set:
    # Bytes above 0x7f count as word characters, so text in any script has tokens.
    tokens = re.findall(rb"[0-9A-Za-z_\x80-\xff]+", body)
    return set(zip(*(tokens[i:] for i in range(SHINGLE_TOKENS))))


def similarity(a: bytes, b: bytes) -> dict:
    """How much of the smaller body's text is also in the other one.

    Set containment of 5-token shingles: linear in the input, unlike an edit
    distance, and barely moved by a script the edge injects."""
    sa, sb = _shingles(a), _shingles(b)
    smaller = min(len(sa), len(sb))
    return {
        "ratio": len(sa & sb) / smaller if smaller else 0.0,
        "shingles": smaller,
        "size_ratio": min(len(a), len(b)) / max(len(a), len(b), 1),
    }


def _location(response: dict, base: str) -> tuple | None:
    value = (response.get("headers") or {}).get("location")
    if not value:
        return None
    try:
        u = urlsplit(urljoin(base, value))
        port = u.port or {"https": 443, "http": 80}[u.scheme]
    except (ValueError, KeyError):
        return None
    return (u.scheme, u.hostname, port, u.path or "/") if u.hostname else None


def _compare(reference: dict, observation: dict, base: str, identity) -> tuple[dict, str, str]:
    """(content, evidence, problem). ``problem`` is "" only for a match."""
    none = {"match": "none"}
    code, ref_code = observation.get("status_code"), reference.get("status_code")
    if code != ref_code:
        return none, "", f"it answered {code} where the edge path answered {ref_code}"
    by_cert = bool({"cert-verified", "same-leaf"} & set(identity))

    if 300 <= code < 400 and code != 304:
        mine = _location(observation, base)
        if mine is None or mine != _location(reference, base):
            return none, "", f"both answered {code}, but not with the same Location"
        # Redirects are generic, and the host's own DNS record does not say who
        # answers at the address now.
        if not by_cert and "declared" not in identity:
            return none, "", "a matching redirect needs a certificate for this host"
        return {"match": "redirect"}, f"same {code} redirect as the edge response", ""

    if not 200 <= code < 300:
        return none, "", f"both answered {code}; only a 2xx page or a redirect can be compared"
    a, b = reference.get("body") or b"", observation.get("body") or b""
    if not a or not b:
        return none, "", "there is no response body to compare"
    if min(len(a), len(b)) < MIN_DISTINCT_BODY and not by_cert:
        return none, "", (f"a body under {MIN_DISTINCT_BODY} bytes may be a stock page and "
                          "no certificate identifies the site; try --path with a larger page")

    if a == b and (by_cert or "declared" in identity):
        if reference.get("body_complete") and observation.get("body_complete"):
            return {"match": "exact", "ratio": 1.0}, "body identical to the edge response", ""
        if reference.get("body_capped") and observation.get("body_capped"):
            return ({"match": "exact", "ratio": 1.0},
                    f"first {len(a) // 1024} KB identical to the edge response", "")
    for r in (reference, observation):
        coding = (r.get("headers") or {}).get("content-encoding", "").strip().lower()
        if coding not in ("", "identity"):
            return none, "", "the bodies are compressed and not identical"
    s = similarity(a, b)
    percent = int(s["ratio"] * 100)          # floored: 89.9% must not read as 90%
    content = {"match": "none", "ratio": percent / 100}
    if s["shingles"] < MIN_SHINGLES:
        return content, "", "too little text to compare; try --path with a larger page"
    if s["ratio"] < MIN_CONTAINMENT or s["size_ratio"] < MIN_SIZE_RATIO:
        return content, "", (f"its body differs from the edge response ({percent}% shared text, "
                             f"{int(s['size_ratio'] * 100)}% of the size)")
    return {**content, "match": "similar"}, f"body {percent}% of edge response", ""


# --- judging ------------------------------------------------------------------

def _intercepted(response: dict) -> bool:
    page = match_block_page(response.get("title") or "", response.get("head_text") or "",
                            (response.get("body") or b"").decode("latin-1").lower(),
                            response.get("status") or "")
    return bool(detect_interception(response.get("cert") or {}, page))


def reference_problem(reference: dict | None) -> str | None:
    """Why this response cannot stand for "the edge path accepts the request".

    None when it can. A 5xx is out because the origin may be down for everyone,
    and then a closed port proves nothing about a lock."""
    ref = reference or {}
    if ref.get("phase") != "done" or not ref.get("status_code"):
        return f"the edge path gave no response ({ref.get('error_kind') or 'not fetched'})"
    code = ref["status_code"]
    if code >= 500 or code in _NOT_A_REFERENCE:
        return f"the edge path itself answered {code}"
    if _intercepted(ref):
        return "the edge path is intercepted on the scanner's side"
    if match_block_page(ref.get("title") or "", ref.get("head_text") or "",
                        (ref.get("body") or b"").decode("latin-1").lower(),
                        ref.get("status") or ""):
        return "the edge path answered with a block page"
    return None


def _is_cloud_edge(match: dict) -> bool:
    return (ATT.role_of(match) == "edge" and match.get("deployment") != "on-prem"
            and not ATT._is_addon(match))


def _matches(response: dict, ptrs=(), clean=None) -> list[dict]:
    """Signatures in one direct response.

    The certificate is left out: an edge's own origin CA issues certificates for
    exactly the origins this check is meant to find."""
    return fingerprint({
        "ips": [str(_reached_ip(response["address"]))], "ptr": list(ptrs or ()),
        "tls": {"http": {k: response.get(k) or d for k, d in (
            ("status", ""), ("headers", {}), ("set-cookie-list", []))}},
    }, clean)


def _other_party(observation: dict, ptrs, edges, clean=None) -> tuple[str | None, list[str]]:
    """(evidence that the attributed edge answered, other cloud edges seen)."""
    others = []
    for m in _matches(observation, ptrs, clean):
        vendor = m["vendor"]
        if vendor in _ORIGIN_SIDE and vendor not in edges:
            continue
        if any(EXP._vendor_corresponds(vendor, e) for e in edges):
            return f"{vendor}: {sanitize_text(m['evidence'][0])[:120]}", others
        if _is_cloud_edge(m):
            others.append(vendor)
    return None, others


def _identity(host: str, reference: dict, observation: dict, source: str) -> list[str]:
    """What ties the address to this site, apart from the page it served."""
    out = ["declared"] if source == "declared" else []
    if source in ("rrset", "rrset-unconfirmed"):
        out.append("own-address")
    cert = observation.get("cert") or {}
    issuer = f"{cert.get('issuer_org') or ''} {cert.get('issuer') or ''}".strip().lower()
    verified = observation.get("chain_verified")
    if cert.get("publicly_issued") is None:
        # The marks of a public CA could not be read (no `cryptography`), so a
        # re-signing box cannot be ruled out except by the issuer's name.
        trusted = any(ca in issuer for ca in _PUBLIC_CA_MARKERS)
    else:
        trusted = issuer not in ("", "(empty)") and not pin_trust_warning(cert, verified)
    if not trusted:
        return out
    if verified is True:
        out.append("cert-verified")
    leaf = observation.get("leaf_sha256")
    # A shared default certificate that does not name the host identifies nobody.
    if (leaf and leaf == reference.get("leaf_sha256")
            and cert_covers_host(host, cert) is not False):
        out.append("same-leaf")
    return out


def _refusal(observation: dict) -> tuple[str, str] | None:
    """(basis, evidence) when the address positively rejected the request."""
    kind, code = observation.get("error_kind"), observation.get("status_code")
    if kind == "client-cert-required":
        return "client-certificate", "client certificate required"
    if kind == "sni-rejected":
        return "sni-rejected", "TLS alert: server name not recognised"
    if (kind == "closed" and observation.get("phase") == "request"
            and not observation.get("bytes_received")):
        return "connection-closed", "connection closed after TLS, before any response"
    if observation.get("phase") != "done":
        return None
    if code == 400 and _NGINX_NO_CLIENT_CERT in (observation.get("body") or b"").lower():
        return "client-certificate", "client certificate required (HTTP 400)"
    if code in _REFUSAL_STATUS:
        return "http-status", f"answered HTTP {code}"
    return None


_BASIS_TEXT = {
    "client-certificate": "it demands a client certificate",
    "sni-rejected": "it rejects this server name",
    "connection-closed": "it closes the connection without answering",
    "http-status": "it answers with a refusal status",
}


def _status(response: dict, clean) -> str:
    text = sanitize_text(response.get("status") or "")
    return (clean(text, "status") if clean else text)[:120]


def judge(host: str, reference: dict | None, observation: dict, *, source: str,
          edges=(), ptrs=(), port: int = 443, is_reference: bool = False,
          foreign=(), clean=None) -> dict:
    """What one direct response proves. Pure.

    ``reference`` and ``observation`` are ``scanner.fetch_at`` results.
    ``is_reference`` says both came from the same address and port, so nothing
    was bypassed. ``edges`` are the host's own; ``foreign`` ones were seen only
    after a redirect, so they can answer but not be bypassed.
    Returns ``state``, ``reason`` and ``evidence``, plus
    ``status``, ``refusal_basis``, ``identity`` and ``content`` where they apply.
    ``clean`` filters remote text that is recorded, never what is judged.
    The egress control is the caller's job (see :func:`discount_for_egress`).
    """
    out: dict = {"state": UNPROVEN, "reason": "", "evidence": []}
    if observation.get("status"):
        out["status"] = _status(observation, clean)

    def verdict(state: str, reason: str, *evidence: str) -> dict:
        out["state"], out["reason"] = state, reason
        out["evidence"] += [e for e in evidence if e]
        return out

    kind, phase = observation.get("error_kind"), observation.get("phase")
    problem = reference_problem(reference)
    if kind in ("internal-refused", "bad-address"):
        return verdict(SKIPPED, "not an address this check may contact")
    if phase == "connect":
        what = {"refused": "TCP connection refused",
                "timeout": "TCP connection timed out"}.get(kind)
        if not what:
            return verdict(UNPROVEN, f"no connection from this vantage ({kind}), which says "
                                     "nothing about the origin")
        if problem:
            return verdict(UNPROVEN, f"no connection, and {problem}", what)
        mine, other = _route(observation["address"]), _route(reference["address"])
        if kind == "timeout" and mine != other:
            # A runner whose network drops this kind of traffic looks exactly the same.
            return verdict(UNPROVEN, f"no answer over {mine}, and the edge was only reached "
                                     f"over {other}, so this may be the scanner's own "
                                     "network", what)
        return verdict(UNREACHABLE, "not reachable from this vantage", what)

    if _intercepted(observation):
        return verdict(UNPROVEN, "a middlebox on the scanner's path answered for this address")
    edge_evidence, others = _other_party(observation, ptrs, [*edges, *foreign], clean)
    if edge_evidence:
        return verdict(EDGE, "the edge itself answered here, so this is not a bypass",
                       edge_evidence)
    if others:
        names = ", ".join(others[:3])
        if source != "declared":
            return verdict(UNPROVEN, f"another edge answered here ({names}); declare the "
                                     "address if it is an origin")
        out["evidence"].append(f"the response also names {names}")
    if is_reference:
        return verdict(UNPROVEN, "this is the address the site itself resolves to, so there "
                                 "is no edge path to compare it with")
    if problem:
        return verdict(UNPROVEN, f"nothing to compare with: {problem}")

    refusal = _refusal(observation)
    if refusal:
        basis, evidence = refusal
        out["refusal_basis"] = basis
        return verdict(REFUSED, f"refused from this vantage: {_BASIS_TEXT[basis]}", evidence)
    if phase != "done":
        return verdict(UNPROVEN, f"it was reached but gave no usable response ({kind})")

    identity = _identity(host, reference, observation, source)
    out["identity"] = identity
    content, evidence, mismatch = _compare(
        reference, observation, f"https://{host_header(host, port)}/", identity)
    out["content"] = content
    if "cert-verified" in identity:
        out["evidence"].append(f"certificate verified for {host}")
    if "same-leaf" in identity:
        out["evidence"].append("same certificate as the edge response")
    if mismatch:
        return verdict(UNPROVEN, mismatch)
    if not identity:
        return verdict(UNPROVEN, "the content matches, but nothing ties the address to this "
                                 "site; declare it if it is an origin", evidence)
    if not edges and source != "declared":
        return verdict(UNPROVEN, "no edge was identified for this host, so there is nothing "
                                 "to bypass", evidence)
    return verdict(SERVES_SITE, f"served this site directly, bypassing {edges[0]}" if edges
                   else "served this site directly", evidence)


def discount_for_egress(verdict: dict, why: str) -> dict:
    """Withdraw a claim that needed the scanner to reach the address it dialled."""
    out = {k: v for k, v in verdict.items() if k != "refusal_basis"}
    out.update(state=UNPROVEN, reason=why)
    return out


# --- recording ----------------------------------------------------------------

def apply(result: dict, checks: list[dict], reference: dict | None = None,
          bypassed: bool = True) -> None:
    """Record checks under ``exposure`` and promote the state if one proves it.

    Only ``serves-site`` changes the verdict, and only on a host said to have an
    edge. DIRECT and UNKNOWN hosts keep their state: there is no edge to bypass. Nor
    is there a known one when --verify only showed that something probably filters requests.
    ``bypassed`` is False when the edge turned out to be the redirect target's.
    """
    exposure = result.get("exposure")
    if not isinstance(exposure, dict):
        exposure = result["exposure"] = {}
    exposure["origin_checks"] = checks
    if reference:
        exposure["origin_reference"] = reference
    serving = [c for c in checks if c.get("state") == SERVES_SITE]
    before = exposure.get("exposure")
    if (not serving or before not in (EXP.PROTECTED, EXP.EDGE_UNVERIFIED, EXP.ORIGIN_EXPOSED)
            or (EXP._http_from_elsewhere(result) and not bypassed)
            or EXP.filter_is_all_we_know(result)):
        return
    exposure["passive_exposure"] = before
    exposure["confirmed_by"] = "direct-check"
    if before != EXP.ORIGIN_EXPOSED:
        exposure["exposure"] = EXP.ORIGIN_EXPOSED
        first = serving[0]
        where = host_header(first["address"], 443) + f":{first['port']}"
        exposure["reason"] = f"{where} {first['reason']}"


class _EgressControl:
    """The injected control, asked only when a claim depends on it and at most
    once for each host, port and address family.

    Those three decide which path a connection takes out, so an answer for one
    combination says nothing about another. A control that fails has not passed."""

    def __init__(self, probe, timeout: float):
        self._probe, self._timeout = probe, timeout
        self._lock = threading.Lock()
        self._pending: dict[tuple, _cf.Future] = {}

    def problem(self, host: str, port: int, version: int) -> str | None:
        key = (host, port, version)
        with self._lock:                # never held while a control runs
            answer = self._pending.get(key)
            mine = answer is None
            if mine:
                answer = self._pending[key] = _cf.Future()
        if mine:
            answer.set_result(self._ask(*key))
        return answer.result()

    def _ask(self, host: str, port: int, version: int) -> str | None:
        try:
            if self._probe(host, port, self._timeout, version):
                return ("something on the scanner's path answers TLS for any address, so a "
                        "direct check proves nothing here")
        except Exception as e:
            return (f"the egress control could not run ({type(e).__name__}), so this is "
                    "not proof")
        return None


def _check_host(result: dict, declared, *, fetch, resolve, egress: _EgressControl,
                path: str, timeout: float, pace, clean=None) -> None:
    target, port = str(result.get("host") or ""), result.get("port") or 443
    host = wire_host(target)
    try:
        entries = plan(result, declared, resolve)
    except Exception as e:
        entries = [{"address": None, "port": d.addr_port, "source": "declared",
                    "declared_as": d.addr, "state": UNPROVEN,
                    "reason": f"the check failed ({type(e).__name__})"}
                   for d in _declared_for(result, declared)]
    if not entries:
        return

    def get(addr: str, addr_port: int) -> dict:
        if pace:
            pace(target)
        return fetch(host, port, addr, addr_port, path, timeout,
                     allow_internal=_all_internal(result))

    reference: dict | None = None
    recorded: dict | None = None
    ref_addr = None
    if any("state" not in e for e in entries):
        try:
            ref_addr = _reference_address(result, entries)
            reference = get(ref_addr, port)
            problem = reference_problem(reference)
            status = _status(reference, clean)
        except Exception as e:
            # Left as None, which judge() reads as "no usable reference".
            reference, status = None, ""
            problem = f"the reference request failed ({type(e).__name__})"
        recorded = {"address": ref_addr, "status": status}
        if problem:
            recorded["problem"] = problem

    edges: list[str] = []
    broken: Exception | None = None
    try:
        edges = own_edges(result, reference)
        foreign = [e for e in edge_vendors(result) if e not in edges]
    except Exception as e:
        broken = e
    checks: list[dict] = []
    done: dict[tuple, dict] = {}        # two declarations may share an address
    for entry in entries:
        ptrs = entry.pop("ptr", ())
        key = (entry["address"], entry["port"])
        if "state" not in entry:
            if key not in done:
                try:
                    if broken:          # without the edges nothing can be judged
                        raise broken
                    same = key == (ref_addr, port)
                    observation = reference if same else get(*key)
                    found = judge(host, reference, observation, source=entry["source"],
                                  edges=edges, ptrs=ptrs, port=port,
                                  is_reference=same, foreign=foreign, clean=clean)
                    if found["state"] in (SERVES_SITE, REFUSED):
                        why = egress.problem(host, entry["port"], _version(entry["address"]))
                        if why:
                            found = discount_for_egress(found, why)
                except Exception as e:
                    found = {"state": UNPROVEN, "evidence": [],
                             "reason": f"the check failed ({type(e).__name__})"}
                done[key] = found
            entry.update(done[key])
        checks.append(entry)

    apply(result, checks, recorded, bypassed=bool(edges))


def run(results: list[dict], declared, *, fetch, resolve, egress_control, path: str = "/",
        timeout: float = 8.0, max_workers: int = 8, pace=None, clean=None) -> None:
    """Check every host's origins and record the outcome in ``result["exposure"]``.

    ``fetch`` is ``scanner.fetch_at``, ``resolve`` is ``scanner.resolve`` and
    ``egress_control`` is ``scanner.egress_ignores_destination``. ``pace(host)``,
    if given, is called before each request and may sleep. Hosts run in parallel;
    the addresses of one host do not. A host with nothing to check is untouched.
    ``clean(text, key)`` filters remote text before it is recorded.
    """
    if not results:
        return
    egress = _EgressControl(egress_control, timeout)
    with _cf.ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(results)))) as ex:
        list(ex.map(lambda r: _check_host(r, declared, fetch=fetch, resolve=resolve,
                                          egress=egress, path=path, timeout=timeout,
                                          pace=pace, clean=clean), results))


__all__ = [
    "SERVES_SITE", "REFUSED", "UNREACHABLE", "EDGE", "UNPROVEN", "SKIPPED",
    "STATE_ORDER", "SETTLED", "MIN_DISTINCT_BODY", "KnownOrigin", "DeclarationError",
    "parse_known_origin", "parse_known_origins", "merge_known_origins",
    "undeclared_targets", "unlocked_origins", "unsettled_declared", "worst_state", "normalise_target",
    "edge_vendors", "plan", "similarity", "reference_problem", "judge",
    "discount_for_egress", "apply", "run",
]
