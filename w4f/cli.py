"""CLI entry point: w4f --target host[:port] [...]"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import re
import sys
import threading
import time

from w4f import __version__
from w4f import origincheck as OC
from w4f import request_headers as RH
from w4f.banner import BANNER
from w4f.report import (csv_doc, fmt_block, fmt_compact_block, fmt_rollup, html_doc, metrics_doc,
                        fmt_summary_table, md_doc, needs_detail_block,
                        sarif_doc)
from w4f.scanner import HAVE_CRYPTO, probe_one, split_hostport, valid_port


_TAGLINE = "passive TLS / CDN / WAF / edge fingerprinting"

# Max hostname length per RFC 1035/1123 (253 chars) + port allowance.
_MAX_HOST_LEN = 253


def _is_private_ip(host: str) -> bool:
    """True for RFC1918 / loopback / link-local / CGNAT / documentation IPs.

    Scanning these is a legitimate use (private bank infrastructure,
    loopback in tests), so this only WARNS — it never blocks. The caller
    decides what to do with the warning.
    """
    try:
        import ipaddress
        ip = ipaddress.ip_address(host.split("%")[0])  # strip zone id
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast)


def _validate_hostport(hostport: str) -> tuple[bool, str]:
    """Reject targets that cannot be legitimate scan input.

    Returns (ok, message). A message with ok=True is a warning (kept);
    ok=False means the target is dropped with the reason. Guards against
    malicious --target-json input: control characters / newlines (log
    injection, weird DNS), URI schemes (file:// etc.), and absurdly long
    hostnames (DNS-lookup DoS).
    """
    h = hostport.strip()
    if not h:
        return False, "empty target"
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in h):
        return False, "control character in target"
    if "://" in h:
        return False, "URI scheme not allowed (hostname only)"
    # an explicit but invalid :port (host:99999, host:abc, [v6]:0, host:²) is a
    # typo; reject it with a clear message instead of letting split_hostport
    # silently fall back to 443 (host:port) or carry an out-of-range port
    # ([v6]:port). valid_port keeps int() from raising on exotic digit text.
    _ps = None
    if h.startswith("["):
        _e = h.find("]")
        if _e > 0 and h[_e + 1:_e + 2] == ":":
            _ps = h[_e + 2:]
    elif h.count(":") == 1:
        _ps = h.partition(":")[2]
    if _ps and not valid_port(_ps):
        _shown = _ps if len(_ps) <= 16 else _ps[:16] + "…"
        return False, f"invalid port {_shown!r} (want 1–65535)"
    host, _port = split_hostport(h)
    if len(host) > _MAX_HOST_LEN:
        return False, f"hostname too long ({len(host)} > {_MAX_HOST_LEN})"
    if any(c.isspace() for c in host):
        return False, "whitespace in hostname"
    if _is_private_ip(host):
        return True, f"note: {host} is a private/internal address (scanning anyway)"
    return True, ""


def _domain(hostport: str) -> str:
    """Extract a throttle domain from a host[:port] target."""
    h = split_hostport(hostport)[0].lower()
    # Registrable-ish part (last two labels) so sibling subdomains share
    # backoff; targets are deduped, so per-hostname tracking never repeats.
    # IP literals stay whole.
    if ":" in h or h.replace(".", "").isdigit():
        return h
    parts = h.split(".")
    return ".".join(parts[-2:]) if len(parts) > 2 else h


class Throttle:
    """Per-domain adaptive delay between probes.

    The submit loop sleeps ``base_delay`` between submissions (a flat
    pacing that keeps sweeps polite). On a 429/503 response the per-domain
    delay doubles (cap 10s) so the domain gets breathing room; a success
    resets it to the base. ``--delay 0`` (default) preserves the old
    no-pacing behavior.
    """

    CAP = 10.0
    MULT = 2.0

    def __init__(self, base_delay: float = 0.0):
        self.base = base_delay
        self._delays: dict[str, float] = {}
        self._lock = threading.Lock()

    def delay_for(self, hostport: str) -> float:
        with self._lock:
            return self._delays.get(_domain(hostport), self.base)

    def bump(self, hostport: str) -> float:
        """Called after a 429/503: double the domain delay (capped)."""
        d = _domain(hostport)
        with self._lock:
            cur = self._delays.get(d, self.base) or self.base
            nxt = min(cur * self.MULT, self.CAP)
            self._delays[d] = nxt
            return nxt

    def reset(self, hostport: str) -> None:
        """Called after a success: drop the domain back to base."""
        d = _domain(hostport)
        with self._lock:
            self._delays.pop(d, None)


def _http_status_code(result: dict) -> int | None:
    """Extract the numeric HTTP status from a probe result, if any."""
    try:
        status = ((result.get("tls") or {}).get("http") or {}).get("status") or ""
        m = re.search(r"\s(\d{3})(?:\s|$)", status)   # reason phrase is optional; match scanner-side
        return int(m.group(1)) if m else None
    except Exception:
        return None


def _load_targets_from_json(path: str) -> list[str]:
    """Read a subdomain-enumeration JSON file and return the host list.

    Accepts the subdomainfinder.c99.nl export shape — an array of objects
    like [{"subdomain": "cms.example.com", "ip": "…", "cloudflare": false}]
    — plus any array of strings, or an object with a "subdomains"/"hosts"
    list. The `subdomain` field wins when present; bare strings are used
    as-is. Hosts are trimmed, deduped (case-insensitive), and kept in order.
    """
    with open(path, encoding="utf-8-sig") as f:  # utf-8-sig: strip a leading BOM
        data = json.load(f)

    hosts: list[str] = []
    if isinstance(data, dict):
        for key in ("subdomains", "hosts", "targets", "results"):
            if isinstance(data.get(key), list):
                data = data[key]
                break

    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                sub = item.get("subdomain") or item.get("host") or item.get("name")
            elif isinstance(item, str):
                sub = item
            else:
                continue
            # a null / numeric / nested subdomain value is skipped, never coerced
            # to a scanned host (a `null` field must not become the host "none")
            if not isinstance(sub, str):
                continue
            sub = sub.strip()
            if sub:
                hosts.append(sub)
    return list(dict.fromkeys(h.lower() for h in hosts if h))


def _host_from_token(tok: str) -> str | None:
    """Pull a host[:port] out of a bare host, a URL, or a JSON line.

    Lets w4f sit in the usual recon pipeline: `subfinder -d x | httpx | w4f`
    (httpx prints URLs), `httpx -json | w4f` (one JSON object per line, with a
    `url`/`host`/`input` field), or a plain host list — all on stdin.
    """
    # Strip a leading UTF-8 BOM (U+FEFF): it is neither whitespace nor a control
    # char, so without this it glues to the first token of a BOM-prefixed stdin
    # stream and silently corrupts (then loses) the first host. File loaders open
    # with utf-8-sig; this also covers stdin, which Python does not.
    tok = tok.strip().lstrip("\ufeff").strip()
    if not tok or tok.startswith("#"):
        return None
    if tok[0] in "{[":                       # httpx -json / jsonl record
        try:
            obj = json.loads(tok)
        except ValueError:
            return None
        if isinstance(obj, dict):
            field = (obj.get("url") or obj.get("host") or obj.get("input")
                     or obj.get("subdomain"))
            if not isinstance(field, str):
                return None          # a missing or non-string field is not a host
            tok = field.strip()
        else:
            return None
        if not tok:
            return None
    if "://" in tok:                          # a URL
        from urllib.parse import urlsplit
        u = urlsplit(tok)
        # only http(s) URLs yield a host; anything else (file://, gopher://…)
        # is passed through unchanged so target validation rejects it loudly
        if u.scheme in ("http", "https") and u.hostname:
            # urlsplit(...).port RAISES ValueError on an out-of-range/non-numeric
            # port — a bad-port URL in a --target-file or on stdin would crash the
            # whole run at parse time (worse than a per-host error). Read it once,
            # guarded; on a malformed port pass the token through so target
            # validation rejects it loudly, like a non-http scheme.
            try:
                _port = u.port
            except ValueError:
                return tok
            if _port and not (u.scheme == "https" and _port == 443):
                host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
                return f"{host}:{_port}"
            return u.hostname
        return tok
    return tok


def _read_host_lines(lines) -> list[str]:
    """Targets from a host list, URL list, or JSON lines (one per line).

    Shared by stdin and --target-file. Blank lines and # comments are ignored.
    """
    hosts: list[str] = []
    for raw in lines:
        h = _host_from_token(raw)
        if h:
            hosts.append(h)
    return hosts


def _load_targets_from_file(path: str) -> list[str]:
    """Read a plain-text host list: one host[:port] per line, # comments
    and blank lines ignored."""
    with open(path, encoding="utf-8-sig") as f:  # utf-8-sig: strip a leading BOM
        return _read_host_lines(f)


def _load_targets_from_csv(path: str) -> list[str]:
    """Read a CSV target list.

    Uses the column named ``host`` or ``subdomain`` when the first row is a
    header; otherwise treats every row's FIRST column as the host (bare
    column lists). Skips the header row in the header case. Never raises on
    a malformed row — the caller's validation drops whatever is junk.
    """
    import csv

    hosts: list[str] = []
    with open(path, newline="", encoding="utf-8-sig") as f:  # strip a leading BOM
        rows = list(csv.reader(f))
    if not rows:
        return hosts
    header = [h.strip().lower() for h in rows[0]]
    # a header is present iff some cell names a host-ish column
    host_idx = None
    for i, name in enumerate(header):
        if name in ("host", "subdomain", "hostname"):
            host_idx = i
            break
    if host_idx is not None:
        for row in rows[1:]:
            if row and len(row) > host_idx:
                hosts.append(row[host_idx])
    else:
        for row in rows:
            if row and row[0].strip():
                hosts.append(row[0])
    return hosts


def _risk_rank(r: dict) -> int:
    """Triage order: the hosts that need a human come first.

    error → block page → mTLS → unknown edge → header-only (spoofable)
    verdict → everything confidently identified.
    """
    from w4f.attribution import is_weak
    exp = r.get("exposure") or {}
    if (exp.get("exposure") == "ORIGIN_EXPOSED" or exp.get("inconsistent")
            or exp.get("origin_candidates")):
        return 0
    if r.get("error"):
        return 0
    checks = exp.get("origin_checks") or []
    if OC.worst_state(checks) == OC.SERVES_SITE:
        return 0
    if r.get("block") or r.get("request_filter") or OC.unsettled_declared(checks):
        return 1
    if (r.get("tls") or {}).get("mtls"):
        return 2
    from w4f.report import no_edge, primary_match
    if not r.get("verdict") or no_edge(r):
        return 3
    if is_weak(primary_match(r).get("categories")):
        return 4
    return 5


# --fail-on: let CI gate on security findings that otherwise exit 0. Each check
# reads an already-collected field (no new detection, no extra probe). `error`
# is intentionally absent -- a failed host already forces exit 1.
_FAIL_ON_CHECKS = {
    # Fires on BOTH a raw-origin ORIGIN_EXPOSED verdict AND the mixed-A-record
    # bypass: a host that is PROTECTED on its edge IP but leaves a raw origin in
    # the SAME A-record (exposure.origin_candidates) is a direct CDN bypass the
    # reports flag as critical, so a CI gate on "origin-exposed" must catch it too.
    "origin-exposed": lambda r: (r.get("exposure") or {}).get("exposure") == "ORIGIN_EXPOSED"
                                or bool((r.get("exposure") or {}).get("origin_candidates")),
    "cert-expired":   lambda r: r.get("cert_health") == "expired",
    "cert-expiring":  lambda r: r.get("cert_health") == "expiring",
    "cert-weak":      lambda r: bool(r.get("cert_weak")),
    "block":          lambda r: bool(r.get("block")),
    "mtls":           lambda r: bool(r.get("mtls")),
    "interception":   lambda r: bool(r.get("interception")),
    "unknown-edge":   lambda r: (r.get("attribution") or {}).get("state") == "UNKNOWN",
    "ambiguous":      lambda r: (r.get("attribution") or {}).get("state") == "AMBIGUOUS",
    # Both need --check-origin. origin-unlocked sees only what one record holds
    # here; fail_on_hits() compares with the declared set when it is given one.
    "origin-confirmed": lambda r: any(c.get("state") == OC.SERVES_SITE
                                      for c in (r.get("exposure") or {}).get("origin_checks") or []),
    "origin-unlocked": lambda r: any(c.get("source") == "declared"
                                     and c.get("state") not in OC.SETTLED
                                     for c in (r.get("exposure") or {}).get("origin_checks") or []),
}
# Gates that can never fire unless the origin check ran.
_ORIGIN_CHECK_GATES = ("origin-confirmed", "origin-unlocked")


def parse_fail_on(spec: str) -> list[str]:
    """Validate a comma-separated --fail-on spec. ``any`` expands to every
    check. Every token is validated (``any`` does not short-circuit), so an
    unknown token always raises regardless of position. Raises
    ``ValueError(token)`` on an unknown condition, and ``ValueError("")`` when
    the spec names no condition at all (e.g. ``""`` or ``","``) — a silent
    no-op gate is unsafe for a CI check, so the caller turns it into an error."""
    want: list[str] = []
    saw_any = False
    saw_token = False
    for tok in spec.split(","):
        tok = tok.strip().lower()
        if not tok:
            continue
        saw_token = True
        if tok == "any":
            saw_any = True
            continue
        if tok not in _FAIL_ON_CHECKS:
            raise ValueError(tok)
        if tok not in want:
            want.append(tok)
    if not saw_token:
        raise ValueError("")
    return list(_FAIL_ON_CHECKS) if saw_any else want


def fail_on_hits(results: list[dict], checks: list[str], declared=()) -> dict[str, int]:
    """{check: host-count} for every selected check matching at least one host,
    in the order the checks were given.

    ``declared`` is the set of known origins. With it, ``origin-unlocked`` also
    counts hosts whose declared origin has no recorded check at all."""
    hits: dict[str, int] = {}
    for name in checks:
        pred = _FAIL_ON_CHECKS[name]
        if name == "origin-unlocked" and declared:
            n = len({(u["origin"].host, u["origin"].port)
                     for u in OC.unlocked_origins(declared, results)})
        else:
            n = sum(1 for r in results if pred(r))
        if n:
            hits[name] = n
    return hits


def display_order(results: list[dict], mode: str) -> list[dict]:
    """Console ordering ONLY — the machine outputs (--json/--md/--csv/--sarif)
    stay sorted by hostport so a sweep's files diff cleanly run over run.
    """
    if mode == "host":
        return sorted(results, key=lambda r: r["hostport"])
    if mode == "edge":
        from w4f.report import no_edge, primary_match
        return sorted(results, key=lambda r: (
            "~unknown" if no_edge(r) else primary_match(r).get("vendor", "~unknown"),
            r["hostport"]))
    return sorted(results, key=lambda r: (_risk_rank(r), r["hostport"]))


# An argument that is, or was meant as, a --header flag or a header itself. Ports,
# URLs and IPv6 addresses also have a colon and are not headers.
_MAYBE_HEADER_RE = re.compile(
    r"-H|(?i:--?hea)|(?:--?[\w-]+=)?(?![A-Za-z]:[\\/])[A-Za-z][\w!#$%&'*+.^`|~-]*:"
    r"(?!//|:|\d+(?:$|=|/))")


class _Parser(argparse.ArgumentParser):
    """argparse quotes what it could not parse, which may be part of a secret: an
    unquoted ``--header X-Token: secret`` leaves ``secret`` over. So nothing is
    quoted when any argument looks like a header or an attempt to give one."""

    withhold = False

    def parse_args(self, args=None, namespace=None):
        args = sys.argv[1:] if args is None else list(args)
        self.withhold = any(map(_MAYBE_HEADER_RE.match, map(str, args)))
        try:
            return super().parse_args(args, namespace)
        finally:
            self.withhold = False

    def _get_option_tuples(self, option_string):
        # --header has no abbreviations: --he meant --help before it existed
        return [t for t in super()._get_option_tuples(option_string) if t[1] != "--header"]

    def error(self, message):
        if self.withhold:
            print("error: the arguments could not be parsed. They are not shown, because "
                  "they may hold part of a header. The form is --header 'Name: value', "
                  "with the quotes", file=sys.stderr)
            raise SystemExit(2)
        super().error(message)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="w4f",
        description="Passive TLS/CDN/WAF/edge fingerprinting of API endpoints "
                    "(DNS + one SNI TLS handshake + one GET; no attack payloads).",
    )
    ap.add_argument("--target", action="append", metavar="HOST[:PORT]",
                    help="DNS name or IP, optional :port (default 443). Repeatable. "
                         "Either --target or --target-json is required.")
    ap.add_argument("--target-json", metavar="FILE",
                    help="JSON file of targets to scan — a subdomain-enumeration "
                         "export (array of {\"subdomain\", \"ip\", \"cloudflare\"} "
                         "objects, e.g. subdomainfinder.c99.nl), an array of strings, "
                         "or an object with a subdomains/hosts list. Each subdomain "
                         "is scanned like a --target.")
    ap.add_argument("--target-file", metavar="FILE",
                    help="plain-text host list, one host[:port] per line; "
                         "# comments and blank lines ignored")
    ap.add_argument("--target-csv", metavar="FILE",
                    help="CSV target list — uses the column named host/subdomain "
                         "when the first row is a header, else the first column")
    ap.add_argument("--html", metavar="FILE",
                    help="write a self-contained HTML report (summary cards, "
                         "findings, and the host table) — a shareable deliverable")
    ap.add_argument("--metrics", metavar="FILE",
                    help="write Prometheus text (exposure counts, "
                         "edges, errors, and regressions with --baseline) for a "
                         "textfile collector — dashboard and alert on exposure "
                         "over time")
    ap.add_argument("--baseline", metavar="FILE",
                    help="compare this scan against a previous --json file and "
                         "print what changed (a WAF that disappeared, a host "
                         "that became origin-exposed, a cert that rotated). For "
                         "continuous monitoring: scan on a schedule, keep the "
                         "last --json, and watch the regressions.")
    ap.add_argument("--origins", action="store_true",
                    help="OPT-IN passive origin discovery: resolve same-domain "
                         "certificate SAN siblings via DNS and flag any that "
                         "resolve to a raw origin (PTR) outside the edge range "
                         "— a WAF-bypass lead. Hosts with no recognised edge are "
                         "skipped. DNS only; the SAN hosts are "
                         "never fetched unless --check-origin is set.")
    ap.add_argument("--check-origin", action="store_true",
                    help="OPT-IN active check: does an origin serve this site "
                         "without its CDN/WAF? Sends one ordinary GET, with the "
                         "target's own SNI and Host, to each --known-origin and to "
                         "up to 4 suspect addresses found in the target's own DNS. "
                         "Use it only on systems you are authorised to test: a "
                         "stale DNS record may point at an address that now "
                         "belongs to someone else. Run it from outside the "
                         "origin's allowlist, or an allowlisted origin reads as "
                         "exposed.")
    ap.add_argument("--known-origin", action="append", metavar="HOST[:PORT]=ADDR[:PORT]",
                    help="an origin of a target, for --check-origin. ADDR is an IP "
                         "(bracket IPv6 when giving a port) or a hostname; its port "
                         "defaults to the target's. Only that port is tested, and "
                         "only over TLS: an origin that also serves the site over "
                         "plain HTTP is not noticed. Repeatable, up to 16 per host")
    ap.add_argument("--known-origins", metavar="FILE",
                    help="file of known origins, one 'HOST[:PORT] ADDR[:PORT]' per "
                         "line, # comments ignored. Keeps origin addresses out of "
                         "the command line and CI logs")
    ap.add_argument("--header", action="append", metavar="'NAME: VALUE'|@FILE",
                    help="add a header to every HTTP request, to identify yourself "
                         "when a testing programme asks for it. Repeatable. "
                         "User-Agent replaces w4f's own. @FILE reads one header per "
                         "line (# comments ignored) and keeps the value out of the "
                         "process list and CI logs. After a redirect only the same host, its "
                         "www form and its subdomains receive it. A value that a "
                         "server repeats is hidden in the output if it is recognised")
    ap.add_argument("--path", default="/", help="HTTP path to GET (default /)")
    ap.add_argument("--timeout", type=float, default=8.0,
                    help="connect/TLS/HTTP timeout per host (default 8s)")
    ap.add_argument("--workers", type=int, default=20,
                    help="parallel host count (default 20). Unless an opt-in check "
                         "is on, each host still gets "
                         "exactly one handshake + one GET, so concurrency is not "
                         "per-target load. For a large single-domain sweep lower "
                         "this or set --delay to pace per domain; raise it for a "
                         "diverse fleet")
    ap.add_argument("--fail-on", metavar="COND[,COND...]",
                    help="exit 4 if any host matches a condition, for CI gating. "
                         "Conditions: " + ", ".join(_FAIL_ON_CHECKS) + ", or "
                         "'any'. origin-confirmed (an origin served the site "
                         "directly) and origin-unlocked (a known origin was not "
                         "shown to refuse or be unreachable) need --check-origin. "
                         "A host error already forces exit 1, so 'error' "
                         "is not a condition")
    ap.add_argument("--delay", type=float, default=0.0,
                    help="seconds to sleep between submissions (default 0 = no "
                         "pacing); on a 429/503 the per-domain delay doubles up "
                         "to 10s and resets on success")
    ap.add_argument("--json", metavar="FILE",
                    help="write the full machine-readable result tree to FILE")
    ap.add_argument("--md", metavar="FILE",
                    help="write markdown per-host blocks (for docs) to FILE")
    ap.add_argument("--csv", metavar="FILE",
                    help="write a flat CSV — one row per host (primary verdict) "
                         "with host, port, ips, cname, verdict, confidence, "
                         "signals, mtls, tls_version, alpn, spki, http_status, "
                         "block, error")
    ap.add_argument("--sarif", metavar="FILE",
                    help="write a SARIF 2.1.0 report (security dashboards, "
                         "GitHub Code Scanning) — one result per host with "
                         "rule ids w4f/<vendor>, w4f/block, w4f/mtls, "
                         "w4f/probe-error, w4f/unknown-edge")
    ap.add_argument("--no-http", action="store_true",
                    help="TLS/cert/DNS only, skip the HTTP request")
    ap.add_argument("--verify", action="store_true",
                    help="OPT-IN active probe: send one benign <script> query and "
                         "report the WAF block page (catches silent WAFs like "
                         "FortiWeb/F5-ASM that passive scanning cannot see). If it is "
                         "refused without naming a product, and / is accepted, the "
                         "report says that something probably filters requests. "
                         "Otherwise it says that the request was not refused, which "
                         "does not rule out a WAF, or why it could not tell")
    ap.add_argument("--ws", metavar="PATH", default=None,
                    help="OPT-IN WebSocket upgrade probe: request an upgrade at "
                         "PATH (default /) and report whether the edge answers "
                         "101 Switching Protocols (and from which identity)")
    ap.add_argument("--grpc", action="store_true",
                    help="OPT-IN gRPC health-check probe: POST a gRPC "
                         "health-check frame and report grpc-status / gateway "
                         "identity (best-effort; real gRPC is HTTP/2)")
    ap.add_argument("--version", action="version",
                    version=f"%(prog)s {__version__} — {_TAGLINE}")
    ap.add_argument("--list-signatures", nargs="?", const="text",
                    choices=("text", "json"), default=None, metavar="FORMAT",
                    help="print the detection table (every product w4f knows, its "
                         "role, and which signals carry it) and exit — no scan, no "
                         "network. FORMAT is text (default, greppable) or json. "
                         "Answers 'does it detect my stack?' without reading source.")
    ap.add_argument("--quiet", action="store_true",
                    help="suppress ALL console output (banner, summary table, "
                         "per-host blocks — useful with --json/--md/--csv)")
    ap.add_argument("--sort", choices=("risk", "host", "edge"), default="risk",
                    help="console ordering: risk (default — errors, block "
                         "pages, mTLS, unknown and header-only verdicts "
                         "first), host (alphabetical), or edge (grouped by "
                         "vendor). File outputs are always host-sorted.")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show the FULL per-host detail (cert, SPKI, response "
                         "headers, verdict evidence) instead of the compact "
                         "triage view; the summary table prints either way")
    ap.add_argument("--no-banner", action="store_true",
                    help="suppress the ASCII banner + version tagline (keep "
                         "the summary table and per-host blocks — for piping "
                         "the table into scripts)")
    return ap


# Detection signals a vendor rule may carry, in a stable display order, mapped
# to the short label shown by --list-signatures. `block` is verify-only (a probe
# provokes it), so it is tagged to keep the passive/verify line clear.
_SIGNAL_LABELS = [
    ("nets", "net"), ("cert", "cert"), ("cname", "cname"), ("ptr", "ptr"),
    ("headers", "header"), ("cookies", "cookie"), ("ech", "ech"),
    ("http2", "http2"), ("block", "block(verify)"),
]


def _signature_rows() -> list[dict]:
    """One row per known product: name, role (edge/add-on/origin), signals.

    Reads the in-memory signature table only — no scan, no network. The role
    reuses the engine's own `role_of`/`_is_addon` so the listing can never
    disagree with how a match is actually classified. Add-on is shown in place
    of the edge/origin role because that is how attribution treats it (a
    bot-manager is an add-on to the edge, not a rival)."""
    from w4f.vendors import VENDORS
    from w4f.attribution import role_of, _is_addon
    rows = []
    for name in sorted(VENDORS):
        rules = VENDORS[name]
        m = {"vendor": name, "deployment": rules.get("deployment"),
             "addon": rules.get("addon")}
        role = "add-on" if _is_addon(m) else role_of(m)
        signals = [label for key, label in _SIGNAL_LABELS if rules.get(key)]
        rows.append({"name": name, "role": role,
                     "deployment": rules.get("deployment"), "signals": signals})
    return rows


def format_signature_list(fmt: str = "text") -> str:
    """Render the detection table for --list-signatures (text or json)."""
    rows = _signature_rows()
    if fmt == "json":
        return json.dumps(rows, indent=2)
    namew = max((len(r["name"]) for r in rows), default=4)
    rolew = max((len(r["role"]) for r in rows), default=4)
    out = [f"{'PRODUCT':<{namew}}  {'ROLE':<{rolew}}  SIGNALS",
           f"{'-' * namew}  {'-' * rolew}  {'-' * 7}"]
    for r in rows:
        out.append(f"{r['name']:<{namew}}  {r['role']:<{rolew}}  "
                   f"{', '.join(r['signals'])}")
    edges = sum(1 for r in rows if r["role"] == "edge")
    addons = sum(1 for r in rows if r["role"] == "add-on")
    origins = sum(1 for r in rows if r["role"] == "origin")
    out.append("")
    out.append(f"{len(rows)} products — {edges} edge, {addons} add-on, "
               f"{origins} origin. Passive by default; block(verify) needs --verify.")
    return "\n".join(out)


def _known_origins(args) -> dict[OC.KnownOrigin, str]:
    """Read and validate the origin-check options. ValueError says what is wrong.

    Maps each declaration to how an error may refer to it: by its host if it was
    typed on the command line, otherwise only by its line in the file. Even the
    host of a file entry stays unprinted, since swapping the two columns puts
    the origin's address there."""
    given = args.known_origin or args.known_origins is not None
    named = {t.strip().lower() for t in (args.fail_on or "").split(",")}
    if not args.check_origin:
        if given:
            raise ValueError("--known-origin and --known-origins need --check-origin")
        # The raw tokens, because 'any' expands to every gate and must keep
        # working without the flag.
        blind = [g for g in _ORIGIN_CHECK_GATES if g in named]
        if blind:
            raise ValueError(f"--fail-on {', '.join(blind)} needs --check-origin: "
                             "without it the condition can never match")
        return {}
    if args.no_http:
        raise ValueError("--check-origin cannot be combined with --no-http: it compares "
                         "HTTP responses")
    label: dict[OC.KnownOrigin, str] = {}
    for value in args.known_origin or []:
        try:
            d = OC.parse_known_origin(value)
        except ValueError as e:
            raise ValueError(f"--known-origin: {e}") from None
        label[d] = f"{d.host}:{d.port}"
    if args.known_origins is not None:
        try:
            with open(args.known_origins, encoding="utf-8-sig") as f:
                numbered = OC.parse_known_origins(f.read())
        except UnicodeDecodeError:
            raise ValueError(f"--known-origins {args.known_origins!r} is not UTF-8 "
                             "text") from None
        except (OSError, ValueError) as e:
            raise ValueError(f"--known-origins {args.known_origins!r}: {e}") from None
        for number, d in numbered:
            label.setdefault(d, f"line {number} of the --known-origins file")
        if not numbered:
            # an unset CI secret arrives as an empty file
            raise ValueError(f"--known-origins {args.known_origins!r} declares no origin")
    try:
        OC.merge_known_origins(label)
    except OC.DeclarationError as e:
        raise ValueError(f"{e.problem} ({label[e.origin]})") from None
    if "origin-unlocked" in named and not label:
        raise ValueError("--fail-on origin-unlocked needs at least one --known-origin: "
                         "it only judges origins you declare")
    return label


def _check_origins(results: list[dict], declared, args, throttle: Throttle,
                   extra: dict) -> None:
    """Run the origin check over finished results, paced like the probes. ``extra``
    carries the request headers, if any."""
    from w4f import exposure, scanner

    # The throttle knows a target as it was typed; fetch() is given its wire name.
    typed = {scanner.wire_host(r["host"]): r["host"] for r in results}

    def pace(host: str) -> None:
        d = throttle.delay_for(host)
        if d > 0:
            time.sleep(d)

    def fetch(host, *a, **kw) -> dict:
        out = scanner.fetch_at(host, *a, **kw, **extra)
        if out.get("status_code") in (429, 503):
            throttle.bump(typed.get(host, host))
        return out

    OC.run(results, declared, fetch=fetch,
           resolve=lambda name: scanner.resolve(name, per_family=True),
           egress_control=scanner.egress_ignores_destination, path=args.path,
           timeout=args.timeout, max_workers=args.workers, pace=pace,
           clean=extra["headers"].clean if extra else None)
    exposure.annotate(results)          # a promoted host no longer protects its siblings


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    # Coverage enumeration is an early exit: no scan, no network, independent of
    # every other flag (like --version). Print and leave before any target work.
    if args.list_signatures is not None:
        print(format_signature_list(args.list_signatures))
        return 0
    if args.workers < 1:
        ap.error("--workers must be >= 1")
    if args.timeout <= 0:
        ap.error("--timeout must be > 0")
    if args.delay < 0:
        ap.error("--delay must be >= 0")
    try:
        extra = {"headers": RH.parse_arguments(args.header)} if args.header else {}
        known_origins = _known_origins(args)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    fail_on_checks: list[str] = []
    if args.fail_on is not None:
        try:
            fail_on_checks = parse_fail_on(args.fail_on)
        except ValueError as e:
            bad = str(e)
            if bad == "":
                ap.error("--fail-on needs at least one condition; choose from "
                         + ", ".join(_FAIL_ON_CHECKS) + ", any")
            ap.error(f"--fail-on: unknown condition {bad!r}; choose from "
                     + ", ".join(_FAIL_ON_CHECKS) + ", any")
        # certs are only parsed when `cryptography` is installed; without it the
        # cert-* conditions can never match and would SILENTLY pass the gate.
        if not HAVE_CRYPTO:
            _blind = [c for c in fail_on_checks
                      if c in ("cert-expired", "cert-expiring", "cert-weak")]
            if _blind and all(c in _blind for c in fail_on_checks):
                # the whole gate is blind -- as useless (and as unsafe) as an
                # empty spec, so fail closed rather than pass green.
                ap.error("--fail-on " + ", ".join(_blind) + " needs the "
                         "'cryptography' package: certificates are not parsed "
                         "without it, so these conditions can never match "
                         "(install w4f[full])")
            if _blind:
                print("warning: --fail-on " + ", ".join(_blind) + " cannot be "
                      "evaluated without 'cryptography' (certificates are not "
                      "parsed; install w4f[full]); the other conditions still "
                      "apply", file=sys.stderr)
    # --baseline is a CI gate. If it points at a file that is missing,
    # unparseable, or the wrong shape, the regression diff cannot run — and a
    # silent exit 0 would GREEN-PASS a gate that never evaluated. Validate it up
    # front and fail closed (exit 2), the same discipline as the blind cert gate
    # above. A genuine first run has no baseline yet: capture one with --json and
    # gate on later runs, or guard the flag in the workflow — don't point
    # --baseline at nothing and rely on a pass.
    baseline_old = None
    if args.baseline:
        try:
            with open(args.baseline, encoding="utf-8") as f:
                baseline_old = json.load(f)
        except OSError as e:
            ap.error(f"--baseline {args.baseline!r} cannot be read ({e}); a CI gate "
                     "must not pass silently when its baseline is missing")
        except ValueError as e:
            ap.error(f"--baseline {args.baseline!r} is not valid JSON ({e}); capture "
                     "it with a prior --json run")
        if not isinstance(baseline_old, list):
            ap.error(f"--baseline {args.baseline!r} is a JSON "
                     f"{type(baseline_old).__name__}, but a baseline is the array a "
                     "prior --json run writes")

    for flag, val in (("--path", args.path), ("--ws", args.ws)):
        if val and (not val.startswith("/") or any(
                ord(c) <= 0x20 or ord(c) == 0x7F for c in val)):
            ap.error(f"{flag} must start with / and contain no whitespace/control characters")

    targets: list[str] = list(args.target or [])
    # Unreadable / malformed target files are a usage error (exit 2, one
    # line on stderr), not a traceback.
    for flag, path, loader in (
            ("--target-json", args.target_json, _load_targets_from_json),
            ("--target-file", args.target_file, _load_targets_from_file),
            ("--target-csv", args.target_csv, _load_targets_from_csv)):
        if not path:
            continue
        try:
            targets += loader(path)
        except Exception as e:  # noqa: BLE001
            # ANY parse failure on an untrusted target file is a clean usage error
            # (exit 2, one line), never a traceback: OSError (unreadable), ValueError
            # (JSONDecodeError/UnicodeError), csv.Error (NUL byte / oversize field),
            # RecursionError (pathologically nested JSON), and anything else a hostile
            # file provokes. BaseException (KeyboardInterrupt/SystemExit) still escapes.
            print(f"error: cannot read {flag} {path!r}: {e}", file=sys.stderr)
            return 2
    # Pipeline mode: no explicit target source and stdin is not a TTY
    # (e.g. `subfinder -d example.com | w4f`). Same one-per-line format as
    # --target-file, same validation below.
    if not targets and not sys.stdin.isatty():
        targets += _read_host_lines(sys.stdin)

    # Input validation: drop anything that cannot be a legitimate hostname
    # (control chars, URI schemes, overlong names) — a hostile --target-json
    # file must not turn the scan into a DNS DoS or log-injection vector.
    # Private IPs are warned, not dropped: scanning internal infrastructure
    # is a legitimate use of this tool.
    cleaned: list[str] = []
    for t in targets:
        ok, msg = _validate_hostport(t)
        if not ok:
            print(f"warning: dropping target {t!r}: {msg}", file=sys.stderr)
            continue
        if msg:
            print(f"warning: {msg}", file=sys.stderr)
        cleaned.append(t)
    # Deduplicate after validation (case-insensitive), preserving order.
    targets = list(dict.fromkeys(t.lower() for t in cleaned))

    if not targets:
        print("error: nothing to scan — pass --target HOST and/or --target-json "
              "--target-file --target-csv FILE (or pipe hosts on stdin)",
              file=sys.stderr)
        return 2

    strangers = OC.undeclared_targets(known_origins, [split_hostport(t) for t in targets])
    if strangers:
        names = ", ".join(dict.fromkeys(known_origins[d] for d in strangers[:3]))
        print(f"error: a known origin is declared for {names}, which is not among the "
              "targets", file=sys.stderr)
        return 2

    results = []
    throttle = Throttle(args.delay)
    total = len(targets)
    started = time.monotonic()
    show_progress = (not args.quiet) and total > 1
    if show_progress:
        sys.stderr.write(f"\r[0/{total}] scanning...")
        sys.stderr.flush()
    def _paced_probe(h: str) -> dict:
        # Pacing lives in the worker: the submit loop finishes before any
        # result exists, so a 429/503 backoff recorded after as_completed()
        # could never delay anything. Here each probe waits out its domain's
        # CURRENT delay and records the outcome for the probes behind it.
        d = throttle.delay_for(h)
        if d > 0:
            time.sleep(d)
        r = probe_one(h, args.path, args.timeout, not args.no_http,
                      args.verify, args.ws, args.grpc,
                      **({"dns_failures": True} if args.check_origin else {}), **extra)
        code = _http_status_code(r)
        if code in (429, 503):
            throttle.bump(h)
        elif code is not None:
            throttle.reset(h)
        return r

    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {}
        for h in targets:
            futures[ex.submit(_paced_probe, h)] = h
        done = 0
        for fut in cf.as_completed(futures):
            r = fut.result()
            results.append(r)
            done += 1
            if show_progress:
                # live "12/87 hostname" counter on stderr; cleared at the end
                sys.stderr.write(f"\r[{done}/{total}] {futures[fut]}")
                sys.stderr.flush()
    if show_progress:
        sys.stderr.write("\r\033[K")  # clear the progress line
        sys.stderr.flush()
    elapsed = time.monotonic() - started
    # file outputs stay host-sorted for clean run-over-run diffs; the console
    # gets its own (default risk-first) ordering
    results.sort(key=lambda r: r["hostport"])
    from w4f import exposure
    exposure.annotate(results)
    if args.origins:
        from w4f import scanner
        if not getattr(scanner, "HAVE_DNS", False):
            print("warning: --origins needs dnspython for PTR lookups; without "
                  "it no origin candidates can be confirmed", file=sys.stderr)
        exposure.find_origin_candidates(results, scanner.resolve,
                                        max_workers=args.workers)
    if args.check_origin:
        _check_origins(results, known_origins, args, throttle, extra)

    if not args.quiet:
        shown = display_order(results, args.sort)
        if not args.no_banner:
            print(BANNER)
            print(f"  {_TAGLINE}   v{__version__}")
            print()
        print(fmt_summary_table(shown))
        print()
        # Default mode is table-first: a per-host block is printed only for
        # hosts that need a look (needs_detail_block) — a cleanly attributed
        # host is fully described by its table row. --verbose prints the full
        # analytical block for every host.
        for r in shown:
            if args.verbose:
                print(fmt_block(r))
                print()
            elif needs_detail_block(r):
                print(fmt_compact_block(r))
                print()
        if len(results) > 1:
            print(fmt_rollup(results, elapsed))
            print()

    # Baseline diff: compare this scan with a previous --json file.
    baseline_regressions = False
    baseline_reg_count = None
    if args.baseline:
        old = baseline_old  # validated up front: a usable list, or we exited 2
        if isinstance(old, list):
            from w4f import diff as _diff
            from w4f.report import fmt_diff
            d = _diff.diff_results(old, results)
            baseline_regressions = _diff.has_regressions(d)
            baseline_reg_count = d["regressions"]
            if not args.quiet:
                print(fmt_diff(d))
                print()

    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=2, default=str)
        print(f"JSON -> {args.json}", file=sys.stderr)
    if args.md:
        with open(args.md, "w") as f:
            f.write(md_doc(results))
        print(f"MD  -> {args.md}", file=sys.stderr)
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            f.write(csv_doc(results))
        print(f"CSV -> {args.csv}", file=sys.stderr)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as f:
            f.write(sarif_doc(results, tool_version=__version__))
        print(f"SARIF -> {args.sarif}", file=sys.stderr)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(html_doc(results, elapsed, tool_version=__version__))
        print(f"HTML -> {args.html}", file=sys.stderr)
    if args.metrics:
        with open(args.metrics, "w", encoding="utf-8") as f:
            f.write(metrics_doc(results, regressions=baseline_reg_count))
        print(f"METRICS -> {args.metrics}", file=sys.stderr)

    # --fail-on is an explicit opt-in gate: when the user asked to fail on a
    # finding and it is present, that is the signal they want, so exit 4 takes
    # precedence over the generic error/baseline codes below.
    if fail_on_checks:
        hits = fail_on_hits(results, fail_on_checks, known_origins)
        if hits:
            summary = ", ".join(f"{n} {name}" for name, n in hits.items())
            print(f"fail-on: {summary}", file=sys.stderr)
            return 4

    # A host that failed is a real failure: signal it so scripts can tell
    # "all clean" from "some hosts errored" without parsing the JSON.
    if any(r.get("error") for r in results):
        return 1
    # Exit 3 lets a scheduled run alert on a protection regression vs the
    # baseline without parsing the diff (only ever returned with --baseline).
    if baseline_regressions:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
