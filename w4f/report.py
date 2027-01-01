"""Output formatting: per-host console blocks and a doc-ready markdown sweep.

Console output is deliberately plain: aligned `label   value` lines, no
markdown bold/bullets, color only for the verdict. The markdown sweep
(--md) is separate and keeps full markdown for embedding in docs.
"""

from __future__ import annotations

import re

from w4f import attribution as ATT
from w4f import origincheck as OC
from w4f.attribution import attribute
from w4f.exposure import VERIFY_OUTCOMES, filter_codes, verify_outcome, verify_text
from w4f.vendors import INTERESTING_HEADERS

# ANSI
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_RED = "\033[31m"
_MAGENTA = "\033[35m"
_BLUE = "\033[34m"
_BRIGHT_YELLOW = "\033[93m"
_BRIGHT_CYAN = "\033[96m"
_BRIGHT_BLUE = "\033[94m"
_BRIGHT_MAGENTA = "\033[95m"
_BRIGHT_RED = "\033[91m"
_BOLD = "\033[1m"
_CRIT = "\033[1;91m"  # bold bright red — aggressive for mTLS/block/error flags
_DIM = "\033[2m"
_RESET = "\033[0m"

# Per-vendor verdict colors so a glance names the edge. Exact name wins,
# then a family prefix (aws-*, azure-*, tencent-*), then the default.
VENDOR_COLORS: dict[str, str] = {
    "cloudflare": _BRIGHT_YELLOW,          # brand orange ≈ bright yellow
    "cloudflare-waf": _BRIGHT_YELLOW,
    "akamai": _BLUE,
    "fastly": _RED,
    "fastly-waf": _RED,
    "imperva": _YELLOW,
    "aws-cloudfront": _CYAN,
    "aws-waf": _CYAN,
    "azure-frontdoor": _BRIGHT_BLUE,
    "google-gfe": _MAGENTA,
    "gcp-armor": _MAGENTA,
    "f5": _BRIGHT_RED,
    "netscaler": _BRIGHT_RED,
    "fortiweb": _BRIGHT_YELLOW,
    "sucuri": _GREEN,
    "kong": _BRIGHT_CYAN,
    "wso2": _BRIGHT_RED,
    "vercel": _BRIGHT_MAGENTA,
    "squarespace": _BRIGHT_MAGENTA,
    "aliyun": _RED,
    "wangsu": _BRIGHT_BLUE,
    "chinacache": _CYAN,
    "jiasule": _BRIGHT_YELLOW,
    "wswaf": _YELLOW,
    "knownsec": _BRIGHT_CYAN,
    "volcengine": _BRIGHT_MAGENTA,
    "baidu-bfe": _BLUE,
    "baishan": _GREEN,
    "netease": _GREEN,
    "360panyun": _BRIGHT_YELLOW,
    "qiniu": _GREEN,
    "huawei-cloud-cdn": _BRIGHT_BLUE,
    "baidu-cdn": _BLUE,
    "qrator": _YELLOW,
    "360wangzhanbao": _BRIGHT_YELLOW,
    "variti": _YELLOW,
    "uewaf": _BRIGHT_CYAN,
    "airee": _GREEN,
    "jd-cloud": _GREEN,
    "azion": _CYAN,
    "wordpress-vip": _BRIGHT_MAGENTA,
    "bunny": _BRIGHT_RED,
    "gcore": _BRIGHT_CYAN,
    "wedos": _GREEN,
    "myra": _BRIGHT_YELLOW,
    "naver": _GREEN,
    "kakao": _BRIGHT_MAGENTA,
    "cdnetworks": _CYAN,
    "sakura": _BLUE,
}
_VENDOR_PREFIX_COLORS: list[tuple[str, str]] = [
    ("aws-", _CYAN), ("azure-", _BRIGHT_BLUE), ("tencent-", _BRIGHT_MAGENTA),
]
# Plain origin stacks are DIM (they are the origin, not the edge). The list
# used to be hand-maintained here and had already drifted from the signature
# table (it was missing aws-ec2); the vendors declare `deployment` now, so
# that is the single source of truth.

_LABEL = 10  # column width for the left-hand label


def _color_enabled() -> bool:
    """Colors when stdout is a TTY and NO_COLOR is not set."""
    import os
    import sys
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return sys.stdout.isatty()
    except Exception:
        return False


def _wrap(text: str, code: str) -> str:
    """Wrap text in color+reset, or return it plain when colors are off."""
    if not _color_enabled():
        return text
    return f"{code}{text}{_RESET}"


def _vendor_color(vendor: str) -> str:
    if not _color_enabled():
        return ""
    if vendor in VENDOR_COLORS:
        return VENDOR_COLORS[vendor]
    if ATT.role_of({"vendor": vendor}) == "origin":
        return _DIM
    for prefix, color in _VENDOR_PREFIX_COLORS:
        if vendor.startswith(prefix):
            return color
    return _GREEN


def _row(label: str, value: str) -> str:
    return f"{label:<{_LABEL}}{value}"


def _row2(label: str, value: str) -> str:
    """Indented label/value row for the triage block — the 2-space indent plus
    an 8-wide label keeps values in the same column as :func:`_row`."""
    # A label that fills (or exceeds) the 8-wide field gets no padding space, so
    # an 8-char label like "EXPOSURE" would butt against the value
    # ("EXPOSUREPROTECTED"). Guarantee a single separator in that case; only the
    # full-width label shifts one column, which is invisible next to the misread.
    sep = "" if len(label) < 8 else " "
    return f"  {label:<8}{sep}{value}"


# Signal-category abbreviations for the "basis" cell. WHAT a verdict rests on
# is more actionable than the percentage those categories sum to: "net+cert"
# is ownership evidence, "hdr" alone is a string anyone can set.
_CAT_ABBR = {
    "netblock": "net", "cert": "cert", "cname": "cname",
    "ptr": "ptr", "headers": "http", "http2": "h2", "cookies": "cookie",
}
def _hp(r: dict) -> str:
    """host:port label tolerant of result trees that predate ``hostport``."""
    return r.get("hostport") or f"{r.get('host', '?')}:{r.get('port', '')}".rstrip(":")


def _basis(m: dict) -> str:
    """``"net+cert+hdr"`` — the signal categories behind one verdict.

    Result trees written before 0.1.32 carry no ``categories`` key; those
    render as ``-`` instead of raising (``--json`` files are re-read by the
    sweep harness).
    """
    cats = m.get("categories") or []
    return "+".join(_CAT_ABBR.get(c, c) for c in cats) or "-"


def _attribution(r: dict) -> dict:
    """The result's attribution, computed on demand for older result trees.

    ``probe_one`` stores it, but ``--json`` files written before the model
    existed (and hand-built test fixtures) do not carry one — deriving it
    here keeps every renderer working on both.
    """
    att = r.get("attribution")
    return att if att else attribute(r)


def primary_match(r: dict) -> dict:
    """The verdict entry the attribution settled on ({} when none matched).

    Not always ``verdict[0]``: an edge outranks a better-evidenced origin,
    and an add-on (cloudflare-waf) reports under its parent.
    """
    ver = r.get("verdict") or []
    vendor = _attribution(r).get("vendor")
    return next((m for m in ver if vendor and m.get("vendor") == vendor),
                ver[0] if ver else {})


def origin_only(r: dict) -> bool:
    """True when the only match is a web server or host, not an edge."""
    att = _attribution(r)
    return att.get("state") == ATT.STATE_ATTRIBUTED and att.get("role") == "origin"


def no_edge(r: dict) -> bool:
    """True when no edge can be named, even though something may have matched."""
    return origin_only(r) or _attribution(r).get("state") == ATT.STATE_UNKNOWN


# Confidence bands are what a reader acts on; the number is the tiebreak.
_BAND_SHORT = {ATT.HIGH: "HIGH", ATT.MEDIUM: "MED", ATT.LOW: "LOW"}
_BAND_COLOR = {ATT.HIGH: _GREEN, ATT.MEDIUM: _YELLOW, ATT.LOW: _DIM}


def _conf_cell(att: dict) -> str:
    """``HIGH 92`` — band first, because that is the decision."""
    if att.get("state") == ATT.STATE_AMBIGUOUS:
        cands = att.get("candidates") or []
        if cands:
            band = _BAND_SHORT.get(cands[0].get("confidence"), "?")
            return f"{band} {cands[0].get('score', 0)}"
        return "-"
    if att.get("score") is None:
        return "-"
    return f"{_BAND_SHORT.get(att.get('confidence'), '?')} {att['score']}"


def _basis_pretty(basis) -> str:
    """``net + cname + hdr`` — spaced for the per-host block."""
    return " + ".join(_CAT_ABBR.get(c, c) for c in (basis or [])) or "-"


def _candidate_line(cand: dict, indent: str = "  ", width: int = 30) -> str:
    """``  cloudflare                     HIGH  92`` — one candidate, aligned."""
    vendor = cand.get("vendor", "?")
    color = _vendor_color(vendor)
    name = _wrap(vendor, _BOLD + color) if color else _wrap(vendor, _BOLD)
    pad = " " * max(1, width - len(vendor))
    band = cand.get("confidence") or "?"
    band_txt = _wrap(f"{band:<6}", _BAND_COLOR.get(band, ""))
    return f"{indent}{name}{pad}{band_txt}{cand.get('score', 0):>3}"


def fmt_verdict(verdict: list[dict]) -> str:
    if not verdict:
        return "unknown-edge (no signature matched)"
    return ", ".join(
        f"{m.get('vendor') or '?'}({m.get('confidence', 0)}%, {_basis(m)})" for m in verdict
    )


# --- origin checks (--check-origin), shared by every output -------------------

_CHECK_COLOR = {OC.SERVES_SITE: _CRIT, OC.REFUSED: _GREEN, OC.UNREACHABLE: _GREEN}


def _origin_checks(r: dict) -> list[dict]:
    checks = (r.get("exposure") or {}).get("origin_checks")
    return [c for c in checks if isinstance(c, dict)] if isinstance(checks, list) else []


def _confirmed_exposure(r: dict) -> bool:
    exp = r.get("exposure") or {}
    return exp.get("exposure") == "ORIGIN_EXPOSED" and exp.get("confirmed_by") == "direct-check"


def _check_where(c: dict) -> str:
    from w4f.scanner import sanitize_text
    name = sanitize_text(c.get("address") or c.get("declared_as") or c.get("name") or "?")
    return (f"[{name}]" if ":" in name else name) + f":{sanitize_text(c.get('port', '?'))}"


def _check_source(c: dict) -> str:
    """Where the address came from, with the name it was found under if it
    differs from the address."""
    from w4f.scanner import sanitize_text
    name = c.get("declared_as") or c.get("name")
    out = str(c.get("source") or "?")
    if name and name != c.get("address"):
        out += f" as {name}" if c.get("source") == "declared" else f" {name}"
    return sanitize_text(out)


def _check_reason(c: dict) -> str:
    from w4f.scanner import sanitize_text
    out = sanitize_text(c.get("reason") or "")
    if c.get("refusal_basis"):
        out += f" (basis: {sanitize_text(c['refusal_basis'])})"
    return out


def _check_evidence(c: dict) -> str:
    from w4f.scanner import sanitize_text
    return sanitize_text("; ".join(str(e) for e in c.get("evidence") or []))


def _check_detail(c: dict) -> str:
    return "; ".join(filter(None, (_check_reason(c), _check_evidence(c))))


def _check_summary(checks: list[dict]) -> str:
    """One line per host for SARIF: every address with its state and reason."""
    return "; ".join(f"{_check_where(c)} {c.get('state')} ({_check_reason(c)})" for c in checks)


def _filter_text(r: dict) -> tuple[str, str] | None:
    """(what was seen, what it does and does not mean) for a --verify refusal that
    names no product."""
    codes = filter_codes(r)
    if not codes:
        return None
    return (f'an ordinary request for "/" got {codes[0]}, the --verify request got {codes[1]}',
            "something probably filters requests, in front of this host or on it, possibly the "
            "application itself; not identified, and this does not show how well it filters")


def _with_filter(block: str, r: dict) -> str:
    """Append the unnamed-filter finding, or else what --verify showed. Like the origin
    checks, at the end, because a block can end early on any attribution state."""
    text = _filter_text(r)
    if not text:
        text = verify_text(r)
        return "\n".join([block, _row2("VERIFY", _wrap(text, _DIM))]) if text else block
    return "\n".join([block, _row2("FILTER", _wrap(text[0], _YELLOW)),
                      _row2("", _wrap(text[1], _DIM))])


def _with_origin_checks(block: str, r: dict) -> str:
    """Append the origin checks to a finished per-host block.

    Appended here because a block can end early on any attribution state, an
    errored host included, and a declared origin must never go unmentioned."""
    checks = _origin_checks(r)
    if not checks:
        return block
    lines = [block]
    if _confirmed_exposure(r) and "ORIGIN EXPOSED" not in block:
        lines.append(_row2("EXPOSURE", _wrap(
            "ORIGIN EXPOSED — " + r["exposure"].get("reason", ""), _CRIT)))
    width = max(len(_check_where(c)) for c in checks)
    for i, c in enumerate(checks):
        state = str(c.get("state"))
        lines.append(_row2("CHECKED" if i == 0 else "",
                           f"{_check_where(c):<{width}}  "
                           + _wrap(f"{state:<11}", _CHECK_COLOR.get(state, _YELLOW))
                           + f"  {_check_source(c)}"))
        for text in filter(None, (_check_reason(c), _check_evidence(c))):
            lines.append(_row2("", _wrap(text, _DIM)))
    return "\n".join(lines)


def fmt_block(r: dict) -> str:
    return _with_origin_checks(_with_filter(_full_block(r), r), r)


def _full_block(r: dict) -> str:
    att = _attribution(r)
    if r.get("error") and not (r.get("verdict") or (r.get("tls") or {}).get("cert")):
        return f"{r['hostport']}\n{_row('error', _wrap(r['error'], _RED))}"

    res = r.get("resolved") or {}
    tls = r.get("tls") or {}
    cert = tls.get("cert") or {}

    lines = [
        _wrap(_hp(r), _CYAN),
        _row("ip", ", ".join(res.get("ips", ["-"]))),
    ]
    if res.get("ptr"):
        lines.append(_row("ptr", ", ".join(res["ptr"][:3])))
    if res.get("cname"):
        lines.append(_row("cname", ", ".join(res["cname"][:5])))
    lines.append(
        _row(
            "tls",
            f"{tls.get('tls_version') or '-'}  {tls.get('cipher') or '-'}"
            f"  ALPN {tls.get('alpn') or '-'}",
        )
    )
    if r.get("http2_negotiated"):
        lines.append(_row("  http2", _wrap("negotiated h2; GET used HTTP/1.1 (header view is the 1.1 view)", _YELLOW)))
    _h2 = tls.get("http2")
    if isinstance(_h2, dict) and _h2.get("fingerprint"):
        # the fingerprint is synthesised from parsed integers + fixed frame-type
        # names, so it carries no raw remote text and needs no sanitising.
        lines.append(_row("  h2 fp", _wrap(str(_h2["fingerprint"]), _DIM) + _wrap("  (passive h2 SETTINGS)", _DIM)))
    if tls.get("mtls"):
        lines.append(_row("mtls", _wrap("server wants a CLIENT certificate", _RED)))
    if cert.get("subject"):
        issuer = f"{cert.get('issuer_org') or cert.get('issuer')}"
        # chain trust is evidence too — the scanner records it but the
        # console never showed it (only --json did).
        cv = r.get("chain_verified")
        if cv is True:
            issuer += _wrap("  (chain verified)", _DIM)
        elif cv is False:
            issuer += _wrap("  (chain NOT verified)", _YELLOW)
        lines.append(_row("cert", issuer))
        # a wildcard cert can carry 50+ SANs — that one line used to bury the
        # whole block; the full list stays in --json
        lines.append(_row("  san", _san_summary(cert, limit=6) or "-"))
    if r.get("cert_mismatch"):   # independent of the cert block: a miss matters
        pf = ", ".join(r["cert_mismatch"].get("presented_for") or [])
        lines.append(_row("!cert", _wrap(
            f"does NOT cover {r['host']} — presented for: {pf[:70]}", _CRIT)))
    _d = _finite_num(cert.get("days_remaining"))
    if _d is not None:
        from w4f import exposure as EXP
        _di = int(_d) if _d == int(_d) else _d       # 45, not 45.0
        _span = (f"{cert.get('not_before','')[:10]} -> {cert.get('not_after','')[:10]}"
                 f"  ({_di}d left)")
        if _d < 0:
            lines.append(_row("!cert", _wrap(f"EXPIRED {abs(_di)}d ago  {_span}", _CRIT)))
        elif _d <= EXP.CERT_SOON_DAYS:
            lines.append(_row("!cert", _wrap(f"EXPIRES in {_di}d  {_span}", _YELLOW)))
        else:
            lines.append(_row("  valid", _span))
    if r.get("cert_weak"):
        lines.append(_row("!cert", _wrap("WEAK CRYPTO: " + "; ".join(r["cert_weak"]), _CRIT)))
    if cert.get("spki_sha256"):
        lines.append(_row("  spki", cert.get("spki_sha256")))
        if r.get("pin_caveat"):
            lines.append(_row("", _wrap("UNVERIFIED PIN — " + r["pin_caveat"], _YELLOW)))
    if r.get("ws"):
        ws = r["ws"]
        if ws.get("upgrade_supported"):
            lines.append(_row("ws", _wrap(f"101 Switching Protocols (accept: {ws.get('sec_websocket_accept') or '-'})", _GREEN)))
        elif ws.get("status"):
            lines.append(_row("ws", f"upgrade {ws['status']}"))
        elif ws.get("error"):
            lines.append(_row("ws", _wrap(ws["error"], _DIM)))
    if r.get("grpc"):
        g = r["grpc"]
        if g.get("grpc_supported"):
            msg = f"supported (grpc-status {g.get('grpc_status', '?')})"
            if g.get("grpc_message"):
                msg += f"  {g['grpc_message']}"
            lines.append(_row("grpc", _wrap(msg, _GREEN)))
        elif g.get("status"):
            lines.append(_row("grpc", f"rejected {g['status']}"))
        elif g.get("error"):
            lines.append(_row("grpc", _wrap(g["error"], _DIM)))
    if cert.get("key_type"):
        lines.append(
            _row("  key", f"{cert.get('key_type')} {cert.get('key_size','')}  {cert.get('signature')}")
        )

    hint = ATT.https_rr_summary(r)
    if hint:
        lines.append(_row("https-rr", _wrap(hint, _DIM)))

    http = tls.get("http")
    if http:
        status = str(http.get("status", "-") or "-")
        # truncate long error tails like "( _ssl.c:2578)" — the useful part is
        # the alert name, not the C source location.
        if status.startswith("ERROR:"):
            status = re.sub(r"\s*\(_ssl\.c:\d+\)$", "", status)
        lines.append(_row("http", status[:90]))
        # The redirect chain decides WHICH host the headers above describe:
        # the apex is often a bare redirector and the WAF only sits on www.
        # Recorded since 0.1.10, shown nowhere until 0.1.32.
        if http.get("redirects"):
            hops = http["redirects"]
            chain = " -> ".join(h[:60] for h in hops[:3])
            if len(hops) > 3:
                chain += f" -> (+{len(hops) - 3} more)"
            lines.append(_row("  chain", _wrap(chain, _YELLOW)))
            lines.append(_row("  final", f"{http.get('final_host') or '-'}"
                                         f"  (headers above are from here)"))
        if http.get("redirect_stopped"):
            lines.append(_row("  note", _wrap(
                f"last redirect not followed: {http['redirect_stopped']}", _YELLOW)))
        if r.get("evidence_split"):
            sp = r["evidence_split"]
            lines.append(_row("  note", _wrap(
                f"DNS/cert/netblock evidence is for {sp['dns_tls_host']}; "
                f"HTTP evidence is for {sp['http_host']}", _YELLOW)))
        interesting = []
        for h, v in (http.get("headers") or {}).items():
            if any(re.match(hp, h) for hp in INTERESTING_HEADERS):
                interesting.append(f"{h}={v[:70]}")
        if interesting:
            # vendor-ish headers first: the list is capped at 8, and generic
            # security headers (HSTS/CSP/X-Frame-Options) used to push the
            # actual fingerprint (server, via, x-cache) off the end
            interesting.sort(key=lambda hv: hv.split("=", 1)[0].lower() in _LEAD_NOISE)
            # one header per line so long cookies/server strings don't wrap ugly
            for hdr in interesting[:8]:
                lines.append(_row("  hdr", hdr))

    lines.extend(_analysis_sections(att, r))

    blk = r.get("block")
    if blk:
        how = ("block page returned to the NORMAL request"
               if blk.get("source") == "passive" else "provoked by --verify")
        if blk.get("host"):
            from w4f.scanner import sanitize_text
            how += f", by {sanitize_text(blk['host'])}, where this host redirects"
        # the page can name the product variant even when the vendor's own
        # signature cannot (Imperva cloud vs on-prem)
        dep = f" ({blk['deployment']})" if blk.get("deployment") else ""
        lines.append(
            _row("block", _wrap(
                f"{blk['vendor']}{dep} — {blk['title']} ({blk.get('status','')})"
                f" [{blk.get('confidence', 95)}% conf]",
                _YELLOW))
        )
        lines.append(_row("     ", _wrap(how, _DIM)))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Triage view (default): summary table + per-host blocks + sweep rollup.
# ---------------------------------------------------------------------------


def _term_width() -> int | None:
    """Terminal width for adaptive columns, or None when output is piped.

    Piped output NEVER drops columns — a redirected sweep must be complete
    and identical regardless of the terminal that happened to produce it.
    """
    import shutil
    import sys
    try:
        if not sys.stdout.isatty():
            return None
    except Exception:
        return None
    return shutil.get_terminal_size((100, 24)).columns


def _pad(colored: str, plain: str, width: int, align: str = "<") -> str:
    """Pad a possibly-colored cell to `width` using its PLAIN length.

    Padding inside the ANSI escape would make str.ljust count the escape
    bytes and break every column to the right.
    """
    fill = " " * max(0, width - len(plain))
    return colored + fill if align == "<" else fill + colored


def _flag_tokens(r: dict) -> list[tuple[str, str]]:
    """(text, color) for each critical flag — one source of truth for the
    table's NOTES column and the per-host block header."""
    tls = r.get("tls") or {}
    http = tls.get("http") or {}
    out: list[tuple[str, str]] = []
    if tls.get("mtls"):
        out.append(("mTLS", _CRIT))
    if r.get("block"):
        blk = r["block"]
        tag = f"BLOCK {blk.get('vendor', '')}".rstrip()
        # a page handed to a NORMAL request is a different fact from one an
        # active probe provoked — never let the two blur
        if blk.get("source") == "passive":
            tag += "!"
        out.append((tag, _CRIT))
    if filter_codes(r):
        out.append(("REQUEST-FILTER", _YELLOW))
    elif verify_text(r):
        why = (r.get("verify") or {}).get("why") if verify_outcome(r)[1] else None
        out.append(("verify: " + verify_outcome(r)[0] + (f" ({why})" if why else ""), _DIM))
    if r.get("error"):
        out.append((f"ERR {r['error']}".rstrip(), _CRIT))
    if r.get("interception"):
        out.append(("INTERCEPTED", _CRIT))
    if r.get("pin_caveat"):
        out.append(("UNVERIFIED-PIN", _YELLOW))
    if r.get("cert_mismatch"):
        out.append(("CERT-MISMATCH", _CRIT))
    _ch = r.get("cert_health")
    if _ch is None and (tls.get("cert") or r.get("cert")):
        from w4f import exposure as _EXP
        _ch = _EXP.cert_health(tls.get("cert") or r.get("cert") or {})
    if _ch == "expired":
        out.append(("CERT-EXPIRED", _CRIT))
    elif _ch == "expiring":
        out.append(("CERT-EXPIRING", _YELLOW))
    _cw = r.get("cert_weak")
    if _cw is None and (tls.get("cert") or r.get("cert")):
        from w4f import exposure as _EXP
        _cw = _EXP.cert_weak_crypto(tls.get("cert") or r.get("cert") or {})
    if _cw:
        out.append(("CERT-WEAK", _CRIT))
    if _attribution(r).get("header_mismatch"):
        out.append(("CDN-UNVERIFIED", _YELLOW))
    exp = (r.get("exposure") or {}).get("exposure")
    if exp == "ORIGIN_EXPOSED":
        out.append(("ORIGIN-EXPOSED", _CRIT))
    if (r.get("exposure") or {}).get("inconsistent"):
        out.append(("INCONSISTENT", _YELLOW))
    _oc = (r.get("exposure") or {}).get("origin_candidates") or []
    if _oc:
        out.append((f"ORIGIN-CAND {len(_oc)}", _CRIT))
    if OC.unsettled_declared(_origin_checks(r)):
        out.append(("ORIGIN-UNPROVEN", _YELLOW))
    if r.get("evidence_split"):
        out.append(("SPLIT-EVIDENCE", _YELLOW))
    if http.get("redirect_stopped"):
        out.append(("REDIRECT-STOPPED", _YELLOW))
    if http.get("redirects"):
        final = (http.get("final_host") or "").strip()
        out.append((f"->{final}" if final else "->redirect", _YELLOW))
    return out


def _flags(r: dict) -> list[str]:
    """Critical flags: mTLS / BLOCK / ERR / redirect, styled aggressively."""
    return [_wrap(t, c) for t, c in _flag_tokens(r)]


def _finite_num(x):
    """x as a finite float, or None. Renderers must never raise at render time
    on a reloaded/cross-version/hand-crafted result where a numeric field is a
    string, None, NaN or Inf (the same contract cert_weak_crypto / cert_health
    uphold). A numeric string like "45" still coerces to a real number."""
    try:
        v = float(x)
    except (TypeError, ValueError):
        return None
    return None if v != v or v in (float("inf"), float("-inf")) else v


def _status_code(r: dict) -> str:
    """Bare HTTP status code for the table ("200"/"403"/"ERR"/"-")."""
    # status may be a non-string (a bare 200) in a foreign/reloaded result tree;
    # coerce before matching so one bad host does not crash the whole table.
    status = str(((r.get("tls") or {}).get("http") or {}).get("status") or "")
    if not status:
        return "-"
    if status.startswith("ERROR"):
        return "ERR"
    m = re.search(r"\s(\d{3})(\s|$)", status)
    return m.group(1) if m else "-"


def _tls_cell(r: dict) -> str:
    tls = r.get("tls") or {}
    ver = (tls.get("tls_version") or "").replace("TLSv", "")
    if not ver:
        return "-"
    return f"{ver} {tls.get('alpn') or ''}".strip()


def _san_summary(cert: dict, limit: int) -> str:
    """First `limit` SAN entries + a "+N more" tail; "" when the cert has none.

    A wildcard cert can carry 50+ SANs, which is why both views cap it — the
    triage block tighter than --verbose.
    """
    sans = [s.strip() for s in str(cert.get("san") or "").split(",") if s.strip()]
    if not sans:
        return ""
    out = ", ".join(sans[:limit])
    if len(sans) > limit:
        out += f"  (+{len(sans) - limit} more)"
    return out


def _cert_cell(r: dict) -> str:
    """Issuer org + days remaining — cert identity is fingerprint evidence
    and an expiry cliff is worth seeing in a sweep."""
    cert = (r.get("tls") or {}).get("cert") or r.get("cert") or {}
    org = str(cert.get("issuer_org") or cert.get("issuer") or "").strip()
    org = org.split(",")[0]
    # mark the cut so a clipped CA name reads as clipped, not as a CA called
    # "Sectigo Limite"; the block below prints the full issuer
    if len(org) > 14:
        org = org[:13] + "…"
    days = cert.get("days_remaining")
    if days is None:
        return org or "-"
    return f"{org} {days}d".strip()


# Columns dropped (right to left) when the terminal is too narrow. CERT goes
# first because the block below repeats it; BASIS survives longest because it
# is the column that says whether a verdict can be trusted.
_TABLE_DROP_ORDER = ["cert", "http", "tls", "basis"]
_TABLE_COLS = [
    ("HOST", "host", "<"), ("EDGE", "edge", "<"), ("CONF", "conf", ">"),
    ("BASIS", "basis", "<"), ("TLS", "tls", "<"), ("CERT", "cert", "<"),
    ("HTTP", "http", ">"), ("NOTES", "notes", "<"),
]


def fmt_summary_table(results: list[dict]) -> str:
    """All-hosts table: HOST | EDGE | CONF | BASIS | TLS | CERT | HTTP | NOTES.

    Plain aligned text (no markdown); the edge is colored per-vendor and
    critical flags are bold red so a 20-50 host run scans in one glance.
    BASIS names the signal categories the verdict rests on (net/cert/cname/
    ptr/hdr/cookie) — "net+cert" is ownership evidence, a bare "hdr" is a
    string the origin can set, and that difference matters more than the
    percentage. Columns drop right-to-left on a narrow TTY; piped output
    always carries the full set.
    """
    if not results:
        return ""
    plain: list[dict[str, str]] = []
    for r in results:
        ver = r.get("verdict") or []
        top = primary_match(r)
        att = _attribution(r)
        state = att.get("state")
        # The EDGE cell reports the STATE, not just a name: an ambiguous pair
        # collapsed to its higher-scoring half reads as a confident answer,
        # and an intercepted host's "edge" may not be the target's at all.
        if state == ATT.STATE_AMBIGUOUS:
            edge = "AMBIGUOUS"
        elif state == ATT.STATE_INTERCEPTED:
            edge = "INTERCEPTED"
        elif state == ATT.STATE_ERROR:
            edge = "-"
        elif origin_only(r):
            # a recognised web server is not a recognised edge
            edge = f"unknown ({top.get('vendor', '?')})"
        elif state == ATT.STATE_UNKNOWN:
            edge = "unknown"      # any candidates are listed in the block
        elif ver:
            edge = top.get("vendor", "unknown")
            if len(ver) > 1:
                edge += f" +{len(ver) - 1}"
        else:
            edge = "unknown"
        notes = " ".join(t for t, _ in _flag_tokens(r))
        if len(notes) > 44:
            notes = notes[:41] + "..."
        plain.append({
            "host": _hp(r),
            "edge": edge,
            "conf": "-" if no_edge(r) else _conf_cell(att),
            "basis": _basis(top) if (ver and state not in (
                ATT.STATE_INTERCEPTED, ATT.STATE_UNKNOWN)) else "-",
            "tls": _tls_cell(r),
            "cert": _cert_cell(r),
            "http": _status_code(r),
            "notes": notes,
        })

    widths = {key: max(len(head), max(len(p[key]) for p in plain))
              for head, key, _ in _TABLE_COLS}
    dropped: set[str] = set()
    term = _term_width()
    if term:
        def total() -> int:
            keys = [k for _, k, _ in _TABLE_COLS if k not in dropped]
            return sum(widths[k] for k in keys) + 2 * (len(keys) - 1)
        for key in _TABLE_DROP_ORDER:
            if total() <= term:
                break
            dropped.add(key)

    kept = [c for c in _TABLE_COLS if c[1] not in dropped]
    rows = ["  ".join(_pad(h, h, widths[k], a) for h, k, a in kept).rstrip()]
    for r, cells in zip(results, plain):
        ver = r.get("verdict") or []
        out = []
        for _, key, align in kept:
            val = cells[key]
            if key == "host":
                cell = _wrap(val, _CYAN)
            elif key == "edge":
                cell = _wrap(val, _BOLD + _vendor_color(primary_match(r)["vendor"])) \
                    if ver and not no_edge(r) \
                    else _wrap(val, _DIM)
            elif key == "basis":
                cell = _wrap(val, _YELLOW if (ver and ATT.is_weak(primary_match(r).get("categories")))
                             else _DIM)
            elif key == "notes":
                cell = "  ".join(_wrap(t, c) for t, c in _flag_tokens(r))
                if len(val) > 44:  # was truncated for width math
                    cell = _wrap(val, _CRIT)
            else:
                cell = val
            out.append(_pad(cell, val, widths[key], align))
        rows.append("  ".join(out).rstrip())
    return "\n".join(rows)


# Response headers that say nothing about the edge — excluded from the
# "leads" line so an unknown verdict shows only fingerprintable material.
_LEAD_NOISE = {
    "strict-transport-security", "x-frame-options", "content-security-policy",
    "x-content-type-options", "x-xss-protection", "referrer-policy",
    "x-download-options", "x-permitted-cross-domain-policies",
    "x-ua-compatible", "x-dns-prefetch-control",
}
# Headers whose VALUE is the fingerprint ("server: acme-edge"), so it is kept
# however long; everything else keeps the value only when it is short.
_LEAD_VALUE_HEADERS = {"server", "via", "x-powered-by", "x-cdn", "x-cache",
                       "x-served-by"}


def _unmatched_leads(r: dict, limit: int = 4) -> str:
    """Fingerprintable facts present on an UNKNOWN edge — the lead for the
    next signature file.

    AGENTS.md trap #7/#9: an unknown verdict is a tool gap to fix, not a
    result to accept. The triage block no longer prints the full OBSERVED set
    (that is the --verbose view), so the DNS-delegation leads a reader would
    actually chase — the CNAME and PTR (often the CDN's own naming, e.g. a
    `.somecdn.net` suffix) — are surfaced here alongside the vendor-ish
    headers/cookies that matched nothing.
    """
    http = (r.get("tls") or {}).get("http") or {}
    leads: list[str] = []
    for cn in (r.get("cname") or [])[:1]:
        leads.append(f"cname {cn}")
    for pt in (r.get("ptr") or [])[:1]:
        leads.append(f"ptr {pt}")
    for h, v in (http.get("headers") or {}).items():
        hl = h.lower()
        if hl in _LEAD_NOISE:
            continue
        if hl in ("server", "via", "x-powered-by") or hl.startswith("x-"):
            # A per-request id (x-…-request-id: 2C13:3DAD0C:…) is noise — its
            # NAME is the signal a rule would match on. Keep short values,
            # which is what distinguishes a POP/region marker.
            if v and (hl in _LEAD_VALUE_HEADERS or len(v) <= 16):
                leads.append(f"{h}: {v}")
            else:
                leads.append(h)
    for c in (http.get("set-cookie-list") or [])[:2]:
        leads.append(f"cookie {c.split('=', 1)[0]}")
    if not leads:
        return ""
    shown = " · ".join(leads[:limit])
    if len(leads) > limit:
        shown += f" · +{len(leads) - limit} more"
    return shown


def _evidence_summary(m: dict, limit: int = 3) -> str:
    ev = m.get("evidence") or []
    shown = " · ".join(e[:56] for e in ev[:limit])
    if len(ev) > limit:
        shown += f" · +{len(ev) - limit} more"
    return shown


def _observed_rows(r: dict, indent: str = "    ") -> list[str]:
    """OBSERVED — the facts the scan collected, with no vendor claim."""
    rows = []
    for label, value in ATT.observations(r):
        rows.append(f"{indent}{label:<10}{value}")
    return rows


def fmt_compact_block(r: dict) -> str:
    """The triage block, followed by an unnamed filter and the origin checks, if any."""
    return _with_origin_checks(_with_filter(_compact_block(r), r), r)


def _compact_block(r: dict) -> str:
    """Per-host block, driven by the attribution STATE.

    Each state answers a different question, so each gets its own shape: a
    named edge with its basis, a pair of candidates too close to separate,
    the raw observations behind an unknown, or the warning that the identity
    on the wire belongs to a box on our own path. Full evidence and response
    detail stay behind --verbose (fmt_block).
    """
    att = _attribution(r)
    state = att.get("state")
    head = _wrap(_hp(r), _CYAN)
    flags = _flags(r)
    if flags:
        head += "  " + "  ".join(flags)
    lines = [head]

    if state == ATT.STATE_INTERCEPTED:
        icept = att.get("interception") or {}
        lines.append(_row2("EDGE", _wrap("NOT DETERMINED", _DIM)))
        lines.append(_row2("PATH", _wrap(
            f"INTERCEPTED by {icept.get('by', '?')}", _CRIT)))
        lines.append(_row2("", _wrap(
            "the identity below may belong to the interception device, "
            "not this host", _YELLOW)))
        lines.append("  OBSERVED")
        lines.extend(_observed_rows(r))
        return "\n".join(lines)

    if state == ATT.STATE_ERROR:
        lines.append(_row2("error", _wrap(str(att.get("error", ""))[:100], _CRIT)))
        return "\n".join(lines)

    if state == ATT.STATE_UNKNOWN:
        lines.append(_row2("EDGE", _wrap("UNKNOWN", _DIM)))
        if att.get("header_mismatch"):
            hm = att["header_mismatch"]
            lines.append(_row2("note", _wrap(
                f"a header claims {hm}, but no IP is in {hm}'s published "
                f"ranges — cannot confirm {hm}'s edge (set header, "
                f"misconfiguration, or an uncommon edge IP such as BYOIP)",
                _YELLOW)))
        if att.get("candidates"):
            names = ", ".join(f"{c.get('vendor', '?')} {c.get('score', 0)}"
                              for c in att["candidates"])
            lines.append(_row2("weak", _wrap(f"{names} (too close to separate)", _DIM)))
        # The full observations (IP / CNAME / PTR / cert / SPKI) are the
        # --verbose view. The triage block shows only the fingerprintable
        # headers/cookies that matched NO signature — the lead for the next
        # rule, and the one thing the table row cannot carry.
        leads = _unmatched_leads(r)
        if leads:
            lines.append(_row2("leads", _wrap(leads, _YELLOW)))
        return "\n".join(lines)

    if state == ATT.STATE_AMBIGUOUS:
        cands = att.get("candidates") or []
        lines.append(_row2("EDGE", _wrap("AMBIGUOUS", _YELLOW)))
        for cand in cands:
            lines.append(_candidate_line(cand, indent="    "))
        lines.append("  BASIS")
        for cand in cands:
            lines.append(f"    {cand.get('vendor', '?'):<20}"
                         f"{_wrap(_basis_pretty(cand.get('basis')), _DIM)}")
        return "\n".join(lines)

    # ATTRIBUTED
    if att.get("role") == "origin":
        lines.append(_row2("EDGE", _wrap("UNKNOWN — only the origin was recognised", _DIM)))
    lines.append(_candidate_line({"vendor": att.get("vendor", "?"),
                                  "confidence": att.get("confidence"),
                                  "score": att.get("score", 0)}, indent="  "))
    basis = _basis_pretty(att.get("basis"))
    if att.get("deployment"):
        basis += f"   ({att['deployment']})"
    suffix = ""
    if ATT.is_weak(att.get("basis")):
        suffix = _wrap("   (headers only — spoofable)", _YELLOW)
    lines.append("  " + _wrap(basis, _DIM) + suffix)
    layers = att.get("layers") or []
    if layers:
        # the stack, not a competing claim: edge -> what it fronts
        chain = " → ".join([att.get("vendor", "?")]
                           + [ly.get("vendor", "?") for ly in layers])
        lines.append(_row2("layer", _wrap(chain, _DIM)))
    for alt in att.get("alternatives") or []:
        lines.append(_row2("alt", _wrap(
            f"{alt.get('vendor', '?')}  {alt.get('confidence') or '?'} "
            f"{alt.get('score', 0)}", _DIM)))
    if att.get("error"):
        # evidence survived a failed probe — show both, not one or the other
        lines.append(_row2("error", _wrap(str(att["error"])[:80], _CRIT)))
    hint = ATT.https_rr_summary(r)
    if hint:
        lines.append(_row2("https", _wrap(hint, _DIM)))
    lines.extend(_exposure_lines(r))
    return "\n".join(lines)


def needs_detail_block(r: dict) -> bool:
    """Whether DEFAULT (non-verbose) mode prints a per-host block for `r`.

    The summary table already carries host, edge, confidence, basis, TLS,
    cert issuer, HTTP status and the critical flags. A cleanly ATTRIBUTED
    host is therefore fully described by its table row and gets no block —
    that is what keeps a large sweep table-first and calm. A block is printed
    only when there is something the row cannot say on its own:

      * the state is not a clean attribution (UNKNOWN leads, AMBIGUOUS
        candidates, INTERCEPTED warning, ERROR detail);
      * a critical flag needs elaboration (block page, mTLS, interception,
        probe error that still attributed);
      * a GENUINELY competing edge (a MEDIUM-or-better alternative) is in
        play — worth a second look.

    An origin check (--check-origin) always gets one: its evidence is the point.

    A common origin LAYER (cloudflare → nginx) or a trivial LOW alternative
    is deliberately NOT enough on its own: the table's "EDGE +N" cell already
    signals it and the full stack is in the --verbose view, so forcing a
    block for every layered host would defeat table-first on a large sweep.

    --verbose ignores this and always prints the full analytical block.
    """
    att = _attribution(r)
    if att.get("state") != ATT.STATE_ATTRIBUTED:
        return True
    if r.get("error") or r.get("block") or r.get("interception") or r.get("cert_mismatch"):
        return True
    if (r.get("tls") or {}).get("mtls"):
        return True
    exp = r.get("exposure") or {}
    if (exp.get("exposure") == "ORIGIN_EXPOSED" or exp.get("inconsistent")
            or exp.get("origin_candidates") or _origin_checks(r) or filter_codes(r)):
        return True
    if any((a.get("score") or 0) >= ATT.MEDIUM_AT
           for a in (att.get("alternatives") or [])):
        return True
    return False


def _analysis_sections(att: dict, r: dict) -> list[str]:
    """--verbose: WHY the attribution was reached.

    EDGE names the call, EVIDENCE lists the observations behind it grouped
    by category, ALTERNATIVES shows what else was in play. Scores are shown
    as one number per candidate — never as the arithmetic that produced it.
    """
    state = att.get("state")
    out: list[str] = [""]

    if state == ATT.STATE_INTERCEPTED:
        icept = att.get("interception") or {}
        out.append("EDGE")
        out.append(_row2("", _wrap("NOT DETERMINED", _DIM)))
        out.append("PATH")
        out.append(_row2("", _wrap(f"INTERCEPTED by {icept.get('by', '?')}", _CRIT)))
        out.append(_row2("", _wrap(str(icept.get("evidence", "")), _DIM)))
        out.append(_row2("", _wrap(
            "the identity above may belong to the interception device", _YELLOW)))
        return out

    if state == ATT.STATE_UNKNOWN:
        out.append("EDGE")
        cands = att.get("candidates") or []
        if att.get("header_mismatch"):
            hm = att["header_mismatch"]
            out.append(_row2("", _wrap(
                f"UNKNOWN — a header claims {hm}, but no IP is in {hm}'s "
                f"published ranges; cannot confirm {hm}'s edge (set header, "
                f"misconfiguration, or an uncommon edge IP such as BYOIP)",
                _YELLOW)))
        else:
            out.append(_row2("", _wrap(
                "UNKNOWN — only weak matches, too close to separate" if cands
                else "UNKNOWN — no signature matched", _DIM)))
        for cand in cands:
            out.append(_candidate_line(cand, indent="  "))
            out.append("  " + _wrap(f"  {_basis_pretty(cand.get('basis'))}", _DIM))
        out.extend(_related_section(att))
        leads = _unmatched_leads(r, limit=8)
        if leads:
            out.append("LEADS")
            out.append(_row2("", _wrap(leads, _YELLOW)))
        return out

    if state == ATT.STATE_ERROR:
        out.append("EDGE")
        out.append(_row2("", _wrap(f"ERROR — {att.get('error', '')}", _CRIT)))
        return out

    if state == ATT.STATE_AMBIGUOUS:
        out.append("EDGE")
        out.append(_row2("", _wrap("AMBIGUOUS — candidates too close to separate",
                                   _YELLOW)))
        for cand in att.get("candidates") or []:
            out.append(_candidate_line(cand, indent="  "))
            out.append("  " + _wrap(f"  {_basis_pretty(cand.get('basis'))}", _DIM))
            for line in _evidence_section(cand.get("evidence")):
                out.append("  " + line if line else line)
        out.extend(_related_section(att))
        return out

    # ATTRIBUTED
    out.append("EDGE")
    if att.get("role") == "origin":
        out.append(_row2("", _wrap("UNKNOWN — only the origin was recognised", _DIM)))
        out.append("ORIGIN")
    out.append(_candidate_line({"vendor": att.get("vendor", "?"),
                                "confidence": att.get("confidence"),
                                "score": att.get("score", 0)}, indent="  "))
    detail = _basis_pretty(att.get("basis"))
    if att.get("deployment"):
        detail += f"   ({att['deployment']})"
    out.append("  " + _wrap(f"  {detail}", _DIM))
    if att.get("error"):
        out.append(_row2("", _wrap(f"probe error: {att['error']}", _CRIT)))
    out.extend(_evidence_section(att.get("evidence")))
    layers = att.get("layers") or []
    if layers:
        # LAYER is the stack the edge fronts — deliberately its own section
        # so it can never read as a competing attribution
        out.append("")
        out.append("LAYER")
        out.append(f"  {att.get('vendor', '?')}")
        for ly in layers:
            out.append(_wrap("      ↓", _DIM))
            out.append(f"  {ly.get('vendor', '?')}")
    out.extend(_related_section(att))
    alts = att.get("alternatives") or []
    if alts:
        out.append("")
        out.append("ALTERNATIVES")
        for alt in alts:
            out.append(_candidate_line(alt, indent="  "))
            out.append("  " + _wrap(f"  {_basis_pretty(alt.get('basis'))}", _DIM))
    return out


def _related_section(att: dict) -> list[str]:
    """RELATED: add-ons of the edge, or the network and platform it goes with."""
    related = att.get("related") or []
    out = ["", "RELATED"] if related else []
    for rel in related:
        out.append(_candidate_line(rel, indent="  "))
        out.append("  " + _wrap(f"  {_basis_pretty(rel.get('basis'))}", _DIM))
    return out


def _evidence_section(evidence) -> list[str]:
    """EVIDENCE, one category per heading and one observation per line.

    Grouping by category is the analytical point: a verdict resting on a
    netblock and a certificate is a different claim from one resting on a
    header, and that difference is what a reader has to weigh.
    """
    if not evidence:
        return []
    out = ["", "EVIDENCE"]
    for ev in evidence:
        label = ev.get("label") or "Other"
        out.append(f"  {label}")
        for detail in ev.get("details") or []:
            out.append(_wrap(f"    {detail[:88]}", _DIM))
    return out


def _exposure_lines(r: dict) -> list[str]:
    """One line on where the edge is NOT in the path, shown only when it adds
    something (exposed, inconsistent, or unconfirmed)."""
    exp = r.get("exposure") or {}
    state = exp.get("exposure")
    out: list[str] = []
    if state == "ORIGIN_EXPOSED":
        out.append(_row2("EXPOSURE", _wrap("ORIGIN EXPOSED — " + exp.get("reason", ""), _CRIT)))
    elif state == "EDGE_UNVERIFIED":
        out.append(_row2("EXPOSURE", _wrap("unverified — " + exp.get("reason", ""), _DIM)))
    elif state == "PROTECTED" and exp.get("confirmed_by"):
        # a block-page-confirmed PROTECTED is the payoff of a passive/--verify
        # block detection (a range-confirmed PROTECTED stays in the rollup only);
        # surface it with its provenance so the confirmation is visible per-host.
        out.append(_row2("EXPOSURE", _wrap(
            "PROTECTED — " + exp.get("reason", "") + f" [{exp['confirmed_by']}]", _DIM)))
    if exp.get("inconsistent"):
        sibs = ", ".join(exp.get("protected_siblings") or [])
        out.append(_row2("", _wrap(f"INCONSISTENT — a sibling is protected: {sibs}", _YELLOW)))
    for c in exp.get("origin_candidates") or []:
        ips = ", ".join(c.get("ips") or [])
        where = ("in this A-record" if c.get("via") == "rrset" else "via SAN")
        out.append(_row2("ORIGIN?", _wrap(
            f"possible origin {where} — {c.get('name')} -> {ips} "
            f"(raw origin PTR, outside the edge range)", _CRIT)))
    return out


def _check_counts(results: list[dict]) -> dict[str, int]:
    """Origin checks per state across a sweep; empty when none ran."""
    states = [c.get("state") for r in results for c in _origin_checks(r)]
    return {s: states.count(s) for s in OC.STATE_ORDER} if states else {}


def _verify_counts(results: list[dict]) -> dict[str, int]:
    """Hosts per --verify outcome; empty when it did not run."""
    seen = [o[0] for o in map(verify_outcome, results) if o]
    return {o: seen.count(o) for o in VERIFY_OUTCOMES} if seen else {}


def fmt_rollup(results: list[dict], elapsed: float | None = None) -> str:
    """Sweep rollup: vendor counts, unknowns, flags, weak verdicts.

    For a continuous sweep the aggregate IS the product — 87 rows scroll
    past, this is the part worth reading. Unknown hosts are named (up to a
    few) because they are the signature-mining queue.
    """
    if not results:
        return ""
    counts: dict[str, int] = {}
    unknown: list[str] = []
    weak = 0
    mtls = blocks = errors = 0
    for r in results:
        ver = r.get("verdict") or []
        if ver and not no_edge(r):
            top_match = primary_match(r)
            counts[top_match["vendor"]] = counts.get(top_match["vendor"], 0) + 1
            if ATT.is_weak(top_match.get("categories")):
                weak += 1
        elif not r.get("error"):
            unknown.append(_hp(r))
        if (r.get("tls") or {}).get("mtls"):
            mtls += 1
        if r.get("block"):
            blocks += 1
        if r.get("error"):
            errors += 1

    width = min(_term_width() or 72, 72)
    head = f"{len(results)} hosts"
    if elapsed is not None:
        head += f" · {elapsed:.1f}s"
    lines = [_wrap("── " + head + " " + "─" * max(0, width - len(head) - 4), _DIM)]

    if counts:
        top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        shown = " · ".join(f"{_wrap(v, _vendor_color(v))} {n}" for v, n in top[:8])
        if len(top) > 8:
            shown += f" · +{len(top) - 8} more"
        lines.append(_row("edges", shown))
    if unknown:
        names = ", ".join(unknown[:3])
        if len(unknown) > 3:
            names += f", +{len(unknown) - 3}"
        lines.append(_row("unknown", f"{len(unknown)}  ({names})"))
    flag_bits = []
    if mtls:
        flag_bits.append(_wrap(f"mTLS {mtls}", _CRIT))
    if blocks:
        flag_bits.append(_wrap(f"BLOCK {blocks}", _CRIT))
    filters = sum(1 for r in results if filter_codes(r))
    if filters:
        flag_bits.append(_wrap(f"REQUEST-FILTER {filters}", _YELLOW))
    if errors:
        flag_bits.append(_wrap(f"errors {errors}", _CRIT))
    if flag_bits:
        lines.append(_row("flags", " · ".join(flag_bits)))
    outcomes = _verify_counts(results)
    if outcomes:
        lines.append(_row("verify", " · ".join(f"{o} {n}" for o, n in outcomes.items() if n)))
    if weak:
        lines.append(_row("weak", _wrap(
            f"{weak} verdict{'s' if weak > 1 else ''} "
            f"{'rest' if weak > 1 else 'rests'} on headers only (spoofable) "
            f"— confirm with --verify", _YELLOW)))
    from w4f import exposure as _EXP
    es = _EXP.summary(results)
    exposed = es.get(_EXP.ORIGIN_EXPOSED, 0)
    inconsistent = sum(1 for r in results if (r.get("exposure") or {}).get("inconsistent"))
    candidates = sum(len((r.get("exposure") or {}).get("origin_candidates") or []) for r in results)
    bits = []
    if candidates:
        bits.append(_wrap(f"origin candidates {candidates}", _CRIT))
    if exposed:
        bits.append(_wrap(f"ORIGIN EXPOSED {exposed}", _CRIT))
    if inconsistent:
        bits.append(_wrap(f"inconsistent {inconsistent}", _YELLOW))
    if es.get(_EXP.PROTECTED):
        bits.append(f"protected {es[_EXP.PROTECTED]}")
    if bits:
        lines.append(_row("exposure", " · ".join(bits)))
    states = _check_counts(results)
    if states:
        lines.append(_row("origins", " · ".join(
            _wrap(f"{s} {n}", _CHECK_COLOR.get(s, _YELLOW)) for s, n in states.items() if n)
            + _wrap("  (from this vantage)", _DIM)))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Markdown sweep (--md) — for docs, keeps markdown on purpose.
# ---------------------------------------------------------------------------


def _md(v) -> str:
    """Escape server-controlled text for markdown tables/lists: a hostile
    header, cert name or block title must not forge table cells, break out
    of a row, inject HTML, or inject a markdown link/image (``[x](url)`` /
    ``![x](url)``) that renders as a clickable link or a remote image beacon.
    Escaping the brackets neutralises both link and image syntax."""
    return (str(v).replace("\\", "\\\\").replace("|", "\\|")
            .replace("<", "&lt;").replace(">", "&gt;")
            .replace("[", "\\[").replace("]", "\\]")
            .replace("\r", " ").replace("\n", " "))


def _fmt_md_block(r: dict) -> str:
    lines = [_md_block(r)]
    if _confirmed_exposure(r):
        lines.append(f"- **Exposure**: ORIGIN EXPOSED — {_md(r['exposure'].get('reason', ''))}")
    checks = _origin_checks(r)
    text = _filter_text(r)
    if text:
        lines.append(f"- **Request filter** (--verify): {_md('; '.join(text))}")
    elif verify_text(r):
        lines.append(f"- **Verify**: {_md(verify_text(r))}")
    stopped = ((r.get("tls") or {}).get("http") or {}).get("redirect_stopped")
    if stopped:
        lines.append(f"- **Redirect not followed**: {_md(stopped)}")
    if checks:
        lines.append("- **Origin check** (--check-origin):")
        lines += [f"  - {_md(_check_where(c))} — **{_md(c.get('state'))}** "
                  f"({_md(_check_source(c))}): {_md(_check_detail(c))}" for c in checks]
    return "\n".join(lines)


def _md_block(r: dict) -> str:
    lines = [f"### {_md(r['hostport'])}"]
    if r.get("error"):
        lines.append(f"- **ERROR**: {_md(r['error'])}")
        # DNS-level evidence survives a failed probe (see attribution.py);
        # only stop here when there is nothing else to report.
        if not (r.get("verdict") or (r.get("tls") or {}).get("cert")):
            return "\n".join(lines)
    if r.get("interception"):
        lines.append(f"- **INTERCEPTED** by {_md(r['interception'].get('by', '?'))}: "
                     f"certificate, SPKI pin and any block page below describe "
                     f"that middlebox, NOT this host")
    if r.get("pin_caveat"):
        lines.append(f"- **UNVERIFIED PIN**: {_md(r['pin_caveat'])}")
    res = r.get("resolved") or {}
    tls = r.get("tls") or {}
    cert = tls.get("cert") or {}
    ver = r.get("verdict") or []

    lines.append(f"- **IPs**: {_md(', '.join(res.get('ips', ['-'])))}")
    if res.get("ptr"):
        lines.append(f"- **PTR**: {_md(', '.join(res['ptr'][:3]))}")
    if res.get("cname"):
        lines.append(f"- **CNAME**: {_md(', '.join(res['cname'][:5]))}")
    lines.append(f"- **TLS**: {tls.get('tls_version') or '-'}  ·  {tls.get('cipher') or '-'}"
                 f"  ·  ALPN {tls.get('alpn') or '-'}")
    if tls.get("mtls"):
        lines.append("- **MTLS**: server wants a **CLIENT certificate**")
    if cert.get("subject"):
        lines.append(f"- **Cert subject**: {_md(cert.get('subject'))}")
    if cert.get("issuer"):
        lines.append(f"- **Cert issuer**: {_md(cert.get('issuer'))}")
    if cert.get("san"):
        lines.append(f"- **SAN**: {_md(cert.get('san'))}")
    _d = _finite_num(cert.get("days_remaining"))
    if _d is not None:
        from w4f import exposure as EXP
        _di = int(_d) if _d == int(_d) else _d
        _span = (f"{cert.get('not_before','')[:10]} → {cert.get('not_after','')[:10]} "
                 f"({_di}d left)")
        if _d < 0:
            lines.append(f"- **Valid**: ⚠️ **EXPIRED {abs(_di)}d ago** — {_span}")
        elif _d <= EXP.CERT_SOON_DAYS:
            lines.append(f"- **Valid**: ⚠️ **expires in {_di}d** — {_span}")
        else:
            lines.append(f"- **Valid**: {_span}")
    if r.get("cert_weak"):
        lines.append(f"- **Weak crypto**: ⚠️ {_md('; '.join(r['cert_weak']))}")
    if cert.get("spki_sha256"):
        lines.append(f"- **SPKI SHA-256** (pin value): {cert.get('spki_sha256')}")
    if cert.get("signature"):
        lines.append(f"- **Key/sig**: {cert.get('key_type')} {cert.get('key_size','')} · {cert.get('signature')}")
    http = tls.get("http")
    if http:
        lines.append(f"- **HTTP**: {_md(http.get('status','-'))}")
        interesting = []
        for h, v in (http.get("headers") or {}).items():
            if any(re.match(hp, h) for hp in INTERESTING_HEADERS):
                interesting.append(f"{h}: {v[:80]}")
        if interesting:
            lines.append(f"- **Headers**: {_md(', '.join(interesting))}")
    if ver:
        lines.append("- **Verdict**: edge unknown, these matches are weak and tied:"
                     if _attribution(r).get("state") == ATT.STATE_UNKNOWN
                     else "- **Verdict**:")
        for m in ver:
            lines.append(f"  - {_md(m.get('vendor') or '?')} — "
                         + _md("; ".join(str(e) for e in (m.get("evidence") or []))))
    else:
        lines.append("- **Verdict**: no CDN/WAF signature matched (unknown edge)")
    blk = r.get("block")
    if blk:
        how = "--verify" if blk.get("source") != "passive" else "normal request"
        if blk.get("host"):
            how += f", from {_md(blk['host'])}"
        lines.append(f"- **Block page** ({how}): **{_md(blk['vendor'])}** — "
                     f"{_md(blk['title'])} ({_md(blk.get('status',''))}) "
                     f"[{blk.get('confidence', 95)}% conf]")
    return "\n".join(lines)


def md_doc(results: list[dict]) -> str:
    rows = []
    for r in results:
        host = _md(_hp(r))
        ip = _md(", ".join((r.get("resolved") or {}).get("ips", ["-"])[:2]))
        ver = r.get("verdict") or []
        verdict = _md(fmt_verdict(ver))
        if ver and _attribution(r).get("state") == ATT.STATE_UNKNOWN:
            verdict = f"unknown, weak matches: {verdict}"
        issuer = _md((r.get("tls") or {}).get("cert") and (r["tls"]["cert"].get("issuer_org") or "-") or "-")
        mtls = "**mTLS!**" if r.get("mtls") else ""
        err = _md(r.get("error") or "")
        rows.append(f"| `{host}` | `{ip}` | {issuer} | {verdict} {mtls} | {err} |")
    return (
        "# Endpoint fingerprint sweep\n\n"
        "| Endpoint | Resolved IP | Cert issuer | CDN/WAF verdict | Notes |\n"
        "|---|---|---|---|---|\n" + "\n".join(rows) + "\n\n"
        "## Per-host detail\n\n" +
        "\n\n".join(_fmt_md_block(r) for r in results) + "\n"
    )


# Stable CSV header — one row per host, primary (top) verdict.
CSV_HEADER = [
    "host", "port", "ips", "cname", "verdict", "confidence", "signals",
    "mtls", "tls_version", "alpn", "spki", "http_status", "block", "error",
    # appended (0.1.32) — new columns go on the END so existing column
    # indexes stay valid for anything already parsing this file
    "basis", "final_host",
    # appended (0.1.35) — the attribution state, so a consumer can tell an
    # ATTRIBUTED row from an AMBIGUOUS or INTERCEPTED one without re-deriving
    "state",
    # appended (0.1.45) — "edge" or "origin": what kind of thing `verdict` is
    "role",
    # appended (0.2.0) — exposure state + whether a sibling is better protected
    "exposure", "inconsistent",
    # appended (0.4.0) — count of raw-origin bypass candidates (A-record origins
    # always; SAN siblings with --origins)
    "origin_candidates",
    # appended (0.26.0) — passive TLS-hygiene read: expired / expiring / ok
    "cert_health",
    # appended (0.27.0) — weak-crypto findings (deprecated sig / undersized key)
    "cert_weak",
    # appended — worst --check-origin state; empty when none ran
    "origin_check",
    # appended — an unnamed filter shown by --verify, as "200->403"
    "request_filter",
]


def _csv_safe(v):
    """Make one cell safe for CSV output.

    Two hazards, in order: (1) control characters the stdlib csv writer cannot
    escape — a NUL (`\\x00`) raises "need to escape, but no escapechar set" in
    every quoting mode and would abort the whole `--csv` for one bad host, so
    strip controls via `sanitize_text` (which also folds tab/newline to spaces);
    (2) spreadsheet formula injection in server-controlled cells. Non-strings
    (port ints, etc.) pass through untouched.
    """
    if not isinstance(v, str):
        return v
    from w4f.scanner import sanitize_text
    v = sanitize_text(v)
    # Check past any leading whitespace: sanitize_text folds a leading tab to a
    # space, and some spreadsheet importers TRIM a cell before evaluating it, so
    # " =cmd" (from "\t=cmd") is still a live formula. lstrip() before the test.
    if v.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + v
    return v


def csv_doc(results: list[dict]) -> str:
    """Flat CSV, one row per scanned host (primary/top verdict).

    Uses the stdlib csv module for proper escaping; header row is stable
    (CSV_HEADER). Fields come straight off the result dict — no
    fingerprint-semantics changes, just a tabular projection of what was
    already probed.
    """
    import csv
    import io

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_HEADER)
    for r in results:
        ver = r.get("verdict") or []
        top = primary_match(r)
        tls = r.get("tls") or {}
        http = tls.get("http") or {}
        blk = r.get("block") or {}
        w.writerow([_csv_safe(c) for c in [
            r.get("host") or r.get("hostport", ""),
            r.get("port", ""),
            ", ".join(str(x) for x in (r.get("ips") or [])),
            ", ".join(str(x) for x in (r.get("cname") or [])),
            top.get("vendor", ""),
            top.get("confidence", ""),
            top.get("signals", ""),
            r.get("mtls", ""),
            tls.get("tls_version", ""),
            tls.get("alpn", ""),
            r.get("spki_sha256", ""),
            http.get("status", ""),
            blk.get("vendor", ""),
            r.get("error", ""),
            _basis(top) if top else "",
            http.get("final_host", ""),
            _attribution(r).get("state", ""),
            _attribution(r).get("role") or "",
            (r.get("exposure") or {}).get("exposure", ""),
            bool((r.get("exposure") or {}).get("inconsistent")),
            len((r.get("exposure") or {}).get("origin_candidates") or []),
            r.get("cert_health", ""),
            "; ".join(r.get("cert_weak") or []),
            OC.worst_state(_origin_checks(r)) or "",
            "->".join(filter_codes(r) or ()),
        ]])
    return buf.getvalue()


# SARIF 2.1.0 schema (GitHub Code Scanning / security dashboards).
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_VERSION = "2.1.0"


def _sarif_uri(host: str, port) -> str:
    """URI reference for the scanned endpoint.

    Ordinary hostnames stay bare (existing consumers key on them); only an
    IPv6 literal changes, because "2001:db8::1" parses as a scheme.
    """
    if ":" not in host:
        return host
    return f"https://[{host}]" + (f":{port}" if port and port != 443 else "") + "/"


def _sarif_level(r: dict) -> str:
    """Map a probe result to a SARIF severity level.

    error   — the host could not be probed (DNS failure, probe exception)
    warning — a WAF/CDN edge was positively identified (the finding a
              security dashboard wants surfaced) or --verify found a block
              page; also mTLS (server demands a client cert)
    note    — scan completed with no edge verdict (unknown origin)
    """
    if r.get("error"):
        return "error"
    if ((r.get("block") or {}).get("vendor") or r.get("mtls")
            or (r.get("verdict") and not no_edge(r))):
        return "warning"
    return "note"


def sarif_doc(results: list[dict], tool_version: str = "") -> str:
    """SARIF 2.1.0 report: one result per scanned host.

    Rule ids are namespaced ``w4f/<vendor>`` (e.g. ``w4f/cloudflare``),
    ``w4f/block`` for a --verify block page, ``w4f/mtls`` for a server that
    demands a client certificate, and ``w4f/probe-error`` when the host
    could not be scanned. The host is the SARIF location; evidence and the
    confidence score ride along in properties. No fingerprint-semantics
    changes — this is a projection of the same result dicts as --json.
    """
    import json

    # rules referenced by any result, deduped in first-seen order
    rules: list[dict] = []
    rule_ids: dict[str, int] = {}  # ruleId -> index in rules

    def _rule(rule_id: str, name: str, desc: str, level: str) -> dict:
        if rule_id in rule_ids:
            return rules[rule_ids[rule_id]]
        rule_ids[rule_id] = len(rules)
        r = {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": desc},
            "defaultConfiguration": {"level": level},
        }
        rules.append(r)
        return r

    sarif_results = []
    for r in results:
        host = r.get("host") or r.get("hostport", "")
        err = r.get("error")
        blk = r.get("block") or {}
        ver = r.get("verdict") or []
        top = primary_match(r)
        _att = _attribution(r)
        level = _sarif_level(r)
        props = {
            "hostport": r.get("hostport", host),
            "port": r.get("port", ""),
            "ips": r.get("ips", []) or [],
            "cname": r.get("cname", []) or [],
            "tls_version": (r.get("tls") or {}).get("tls_version", ""),
            "alpn": (r.get("tls") or {}).get("alpn", ""),
            "mtls": bool(r.get("mtls")),
            "spki_sha256": r.get("spki_sha256", ""),
            "pin_caveat": r.get("pin_caveat", ""),
            "http_status": ((r.get("tls") or {}).get("http") or {}).get("status", ""),
            "error": err or "",
            "confidence": top.get("confidence", ""),
            "signals": top.get("signals", ""),
            "categories": top.get("categories", []) or [],
            "basis": _basis(top) if top else "",
            "state": _att.get("state", ""),
            "confidence_band": _att.get("confidence") or "",
            "evidence": top.get("evidence", []) or [],
            "exposure": (r.get("exposure") or {}).get("exposure", ""),
            "inconsistent": bool((r.get("exposure") or {}).get("inconsistent")),
            "origin_candidates": (r.get("exposure") or {}).get("origin_candidates") or [],
        }

        _checks = _origin_checks(r)
        if _checks:
            props["origin_checks"] = _checks
        _filter = _filter_text(r)
        if _filter:
            props["request_filter"] = r["request_filter"]
        if verify_outcome(r):
            props["verify"] = r["verify"]

        if _att.get("state") == ATT.STATE_INTERCEPTED:
            # the identity on the wire may be the middlebox's, so this must
            # never be filed under the vendor rule for the host
            _rule("w4f/interception", "tls-interception",
                  "connection re-signed by a TLS-inspection middlebox on the "
                  "scanner's path", "warning")
            rule_id = "w4f/interception"
            by = (r.get("interception") or {}).get("by", "?")
            message = (f"{host}: TLS intercepted by {by} between the scanner and "
                       f"the target — certificate and SPKI pin describe that "
                       f"device, not this host")
        elif err:
            _rule("w4f/probe-error", "probe-error", "host could not be scanned", "error")
            rule_id = "w4f/probe-error"
            message = f"{host}: {err}"
        elif blk.get("vendor"):
            _rule("w4f/block", "block-page", "WAF block page", "warning")
            rule_id = "w4f/block"
            sender = f"{host}, redirected to {blk['host']}" if blk.get("host") else host
            message = (f"{sender}: WAF block page ({blk['vendor']}) — "
                       f"{blk.get('title', '')} ({blk.get('status', '')})")
        elif r.get("mtls"):
            _rule("w4f/mtls", "mutual-tls", "server demands a client certificate", "warning")
            rule_id = "w4f/mtls"
            message = f"{host}: server demands a client certificate (mTLS)"
        elif origin_only(r):
            _rule("w4f/unknown-edge", "unknown-edge",
                  "no CDN/WAF signature matched (unknown origin)", "note")
            rule_id = "w4f/unknown-edge"
            message = f"{host}: no edge recognised, origin {top['vendor']}"
        elif ver and _att.get("state") == ATT.STATE_UNKNOWN:
            _rule("w4f/unknown-edge", "unknown-edge",
                  "no CDN/WAF signature matched (unknown origin)", "note")
            rule_id = "w4f/unknown-edge"
            names = ", ".join(c["vendor"] for c in _att.get("candidates") or [])
            message = f"{host}: edge not identified, weak matches only ({names})"
        elif ver:
            names = ", ".join(m["vendor"] for m in ver)
            rule_id = f"w4f/{top['vendor']}"
            _rule(rule_id, top["vendor"], f"edge identified as {top['vendor']}", "warning")
            message = (f"{host}: edge {names} — top {top['vendor']} "
                       f"(confidence {top.get('confidence', 0)}%, "
                       f"{top.get('signals', 0)} signals)")
        else:
            _rule("w4f/unknown-edge", "unknown-edge",
                  "no CDN/WAF signature matched (unknown origin)", "note")
            rule_id = "w4f/unknown-edge"
            message = f"{host}: no CDN/WAF signature matched (unknown edge)"

        if rule_id == "w4f/unknown-edge" and verify_text(r):
            message += f"; {verify_text(r)}"
        sarif_results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1},
                }
            }],
            "properties": props,
        })
        if _filter:
            _rule("w4f/request-filter", "request-filter",
                  "something probably filters requests: an ordinary one was accepted and the "
                  "--verify one refused. Not identified, and no measure of how well it "
                  "filters", "note")
            sarif_results.append({
                "ruleId": "w4f/request-filter",
                "level": "note",
                "message": {"text": f"{host}: {'; '.join(_filter)}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })
        _exp = r.get("exposure") or {}
        # Proven beats suspected: one exposure result per host, never both.
        _serving = [c for c in _checks if c.get("state") == OC.SERVES_SITE]
        if _serving:
            _rule("w4f/origin-confirmed", "origin-confirmed",
                  "an origin served this site directly, without its CDN/WAF "
                  "(--check-origin)", "error")
            sarif_results.append({
                "ruleId": "w4f/origin-confirmed",
                "level": "error",
                "message": {"text": f"{host}: {_check_summary(_serving)}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })
        _unproven = OC.unsettled_declared(_checks)
        if _unproven:
            _rule("w4f/origin-unproven", "origin-unproven",
                  "a known origin was not shown to refuse direct requests, nor to "
                  "serve the site (--check-origin)", "note")
            sarif_results.append({
                "ruleId": "w4f/origin-unproven",
                "level": "note",
                "message": {"text": f"{host}: {_check_summary(_unproven)}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })
        if _exp.get("exposure") == "ORIGIN_EXPOSED" and not _serving:
            _rule("w4f/origin-exposed", "origin-exposed",
                  "edge claimed only by a spoofable header while the address is "
                  "a raw origin — the CDN/WAF may be bypassable", "warning")
            sarif_results.append({
                "ruleId": "w4f/origin-exposed",
                "level": "warning",
                "message": {"text": f"{host}: {_exp.get('reason', '')}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })
        if r.get("cert_mismatch"):
            _rule("w4f/cert-mismatch", "cert-mismatch",
                  "the presented TLS certificate does not cover the scanned "
                  "hostname — a misconfigured edge, a default/fallback backend, "
                  "or a leaked origin certificate", "warning")
            _pf = ", ".join(r["cert_mismatch"].get("presented_for") or [])
            sarif_results.append({
                "ruleId": "w4f/cert-mismatch",
                "level": "warning",
                "message": {"text": f"{host}: certificate does not cover {host}"
                                    f" (presented for: {_pf})"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })
        _ch = r.get("cert_health")
        if _ch in ("expired", "expiring"):
            _cd = ((r.get("tls") or {}).get("cert") or r.get("cert") or {}).get("days_remaining")
            # a reloaded/cross-version result may carry a non-numeric days_remaining
            # alongside a stored cert_health; abs() must not raise at render time
            _num = isinstance(_cd, (int, float)) and _cd == _cd and abs(_cd) != float("inf")
            if _ch == "expired":
                _rule("w4f/cert-expired", "cert-expired",
                      "the presented TLS certificate has passed its not-after "
                      "date — expired certificates break clients and signal an "
                      "unmaintained endpoint", "warning")
                _msg = f"{host}: TLS certificate EXPIRED ({abs(_cd)}d ago)" if _num else f"{host}: TLS certificate expired"
                _lvl = "warning"
            else:
                _rule("w4f/cert-expiring", "cert-expiring",
                      "the presented TLS certificate expires soon and has not "
                      "renewed — a failing renewal that will break the endpoint",
                      "note")
                _msg = f"{host}: TLS certificate expires in {_cd}d" if _num else f"{host}: TLS certificate expiring soon"
                _lvl = "note"
            sarif_results.append({
                "ruleId": f"w4f/cert-{_ch}",
                "level": _lvl,
                "message": {"text": _msg},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })
        if r.get("cert_weak"):
            _rule("w4f/cert-weak-crypto", "cert-weak-crypto",
                  "the presented TLS certificate uses deprecated or undersized "
                  "cryptography (SHA-1/MD5 signature, or an RSA/DSA key under "
                  "2048 bits) — weak against forgery and below current baselines",
                  "warning")
            sarif_results.append({
                "ruleId": "w4f/cert-weak-crypto",
                "level": "warning",
                "message": {"text": f"{host}: weak certificate crypto — "
                                    + "; ".join(r["cert_weak"])},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })
        _cands = _exp.get("origin_candidates") or []
        if _cands:
            _rule("w4f/origin-candidate", "origin-candidate",
                  "a raw origin resolves outside the edge range — a possible "
                  "WAF-bypass lead (DNS only): a certificate SAN sibling, or an "
                  "origin IP alongside the edge in the host's own A-record",
                  "warning")
            _c0 = _cands[0]
            _c0ip = (_c0.get("ips") or ["?"])[0]
            _more = " (+%d more)" % (len(_cands) - 1) if len(_cands) > 1 else ""
            sarif_results.append({
                "ruleId": "w4f/origin-candidate",
                "level": "warning",
                "message": {"text": f"{host}: possible origin "
                                    f"{'in A-record' if _c0.get('via') == 'rrset' else 'via SAN'} — "
                                    f"{_c0.get('name')} -> {_c0ip}{_more}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(host, r.get("port"))},
                    "region": {"startLine": 1}}}],
                "properties": props,
            })

    run = {
        "tool": {
            "driver": {
                "name": "w4f",
                "informationUri": "https://github.com/hdyrawan/w4f",
                "version": tool_version or "0",
                "rules": rules,
            }
        },
        "results": sarif_results,
    }
    return json.dumps({
        "$schema": _SARIF_SCHEMA,
        "version": _SARIF_VERSION,
        "runs": [run],
    }, indent=2)


# ---------------------------------------------------------------------------
# Baseline diff (--baseline) — what changed since a previous scan.
# ---------------------------------------------------------------------------

_DIFF_COLOR = {"regression": _CRIT, "change": _YELLOW, "info": _DIM}


def fmt_diff(d: dict) -> str:
    """Render a diff_results() dict: regressions first, then other changes."""
    from w4f import diff as _D
    lines: list[str] = []
    reg = d.get("regressions", 0)
    imp = d.get("improved", 0)
    head = f"changes since baseline — {reg} regression{'' if reg == 1 else 's'}"
    if imp:                                     # not a page; the calibration-review list
        head += f", {imp} improved (verify)"
    width = min(_term_width() or 72, 72)
    lines.append(_wrap("── " + head + " " + "─" * max(0, width - len(head) - 4),
                       _CRIT if reg else _DIM))
    if d.get("added"):
        lines.append(_row("new", f"{len(d['added'])}  ({', '.join(d['added'][:4])}"
                          + (f", +{len(d['added']) - 4}" if len(d['added']) > 4 else "") + ")"))
    if d.get("removed"):
        lines.append(_row("gone", f"{len(d['removed'])}  ({', '.join(d['removed'][:4])}"
                          + (f", +{len(d['removed']) - 4}" if len(d['removed']) > 4 else "") + ")"))
    for entry in d.get("changed") or []:
        lines.append(_wrap(entry["hostport"], _CYAN))
        for c in entry["changes"]:
            tag = c["severity"].upper() if c["severity"] == _D.REGRESSION else c["severity"]
            def _clip(v): return (str(v)[:57] + "…") if len(str(v)) > 58 else str(v)
            arrow = f"{_clip(c.get('old'))} → {_clip(c.get('new'))}"
            if c["field"] == "origin_check":
                # the address comes from the baseline file, which is not trusted
                from w4f.scanner import sanitize_text
                arrow = (f"{_clip(sanitize_text(c.get('address')))} "
                         f"{c.get('old') or 'not checked'} → {c.get('new') or 'not checked'}")
                if {c.get("old"), c.get("new")} & OC.SETTLED:
                    arrow += "  (from this vantage)"
            if c.get("direction") == "improved":
                arrow += "  (improved — verify)"
            lines.append("  " + _wrap(f"{tag:<11}{c['field']}: {arrow}",
                                      _DIFF_COLOR.get(c["severity"], "")))
    if not (d.get("added") or d.get("removed") or d.get("changed")):
        lines.append(_row("", _wrap("no changes", _DIM)))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Metrics (--metrics) — Prometheus text exposition, for a textfile collector.
# ---------------------------------------------------------------------------

def _metric_label(v: str) -> str:
    """A safe Prometheus label value: strip control characters (as every other
    output path does), then escape backslash, quote and newline."""
    from w4f.scanner import sanitize_text
    return (sanitize_text(str(v)).replace("\\", "\\\\")
            .replace('"', '\\"').replace("\n", " "))


def metrics_doc(results: list[dict], regressions: int | None = None) -> str:
    """Prometheus text-exposition metrics for a scan.

    Written to a file with --metrics; drop it where a node_exporter textfile
    collector (or any Prometheus scrape of a file) can read it, to dashboard and
    alert on exposure over time. Pairs with --baseline (the `w4f_regressions`
    series). All metrics are gauges (point-in-time snapshots); label cardinality
    is bounded by the signature table and the fixed exposure states.
    """
    from w4f import exposure as _EXP
    from w4f.report import no_edge, primary_match   # local, avoid cycle churn

    n = len(results)
    exp = _EXP.summary(results)
    errors = sum(1 for r in results if r.get("error"))
    mtls = sum(1 for r in results if (r.get("tls") or {}).get("mtls"))
    inconsistent = sum(1 for r in results if (r.get("exposure") or {}).get("inconsistent"))
    candidates = sum(len((r.get("exposure") or {}).get("origin_candidates") or [])
                     for r in results)
    edges: dict[str, int] = {}
    for r in results:
        # count only a genuinely recognised edge — the same gate as fmt_rollup,
        # so a weak-close-call UNKNOWN host is never named after verdict[0]
        if r.get("verdict") and not no_edge(r):
            v = primary_match(r).get("vendor")
            if v:
                edges[v] = edges.get(v, 0) + 1

    out: list[str] = []

    def metric(name, help_text, samples):
        out.append(f"# HELP {name} {help_text}")
        out.append(f"# TYPE {name} gauge")
        for labels, value in samples:
            lbl = ("{" + ",".join(f'{k}="{_metric_label(v)}"' for k, v in labels) + "}") if labels else ""
            out.append(f"{name}{lbl} {value}")

    metric("w4f_hosts", "Hosts scanned.", [([], n)])
    metric("w4f_errors", "Hosts that could not be scanned.", [([], errors)])
    metric("w4f_mtls", "Hosts demanding a client certificate.", [([], mtls)])
    metric("w4f_exposure", "Hosts by exposure state.",
           [([("state", s)], exp.get(s, 0)) for s in
            ("PROTECTED", "EDGE_UNVERIFIED", "DIRECT", "ORIGIN_EXPOSED", "UNKNOWN")])
    metric("w4f_inconsistent",
           "Hosts protected inconsistently from a sibling.", [([], inconsistent)])
    metric("w4f_origin_candidates",
           "raw-origin bypass leads found (A-record origins always; SAN "
           "siblings with --origins).", [([], candidates)])
    header_mismatch = sum(1 for r in results
                          if (r.get("attribution") or {}).get("header_mismatch"))
    metric("w4f_header_mismatch",
           "Hosts whose CDN header is not confirmed by that CDN's ranges "
           "(possible spoof or misconfiguration).", [([], header_mismatch)])
    if edges:
        metric("w4f_edge", "Hosts by detected edge vendor.",
               [([("vendor", v)], c) for v, c in sorted(edges.items())])
    checks = _check_counts(results)
    if checks:
        metric("w4f_origin_checks",
               "Origin addresses by --check-origin state, as seen from this "
               "scanner's vantage.", [([("state", s)], c) for s, c in checks.items()])
    outcomes = _verify_counts(results)
    if outcomes:
        metric("w4f_verify", "Hosts by what the --verify request showed. Not refused does "
               "not mean that there is no WAF.",
               [([("outcome", o)], c) for o, c in outcomes.items()])
    filters = sum(1 for r in results if filter_codes(r))
    if filters:
        metric("w4f_request_filter",
               "Hosts where --verify suggests that something unnamed filters requests.",
               [([], filters)])
    if regressions is not None:
        metric("w4f_regressions",
               "Hosts whose protection regressed vs the baseline.", [([], regressions)])
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# HTML report (--html) — a self-contained, shareable summary of a sweep.
# ---------------------------------------------------------------------------

_HTML_CSS = """
:root{color-scheme:light dark}
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;
 background:#0b0e14;color:#c9d1d9}
.wrap{max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 4px} .sub{color:#8b949e;margin:0 0 20px;font-size:13px}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 22px}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 16px;min-width:96px}
.card .n{font-size:22px;font-weight:600} .card .l{color:#8b949e;font-size:12px}
.card.crit .n{color:#f85149} .card.warn .n{color:#d29922} .card.ok .n{color:#3fb950}
h2{font-size:15px;margin:22px 0 8px;border-bottom:1px solid #30363d;padding-bottom:4px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #21262d;vertical-align:top}
th{color:#8b949e;font-weight:600}
.exp-PROTECTED{color:#3fb950}.exp-ORIGIN_EXPOSED{color:#f85149;font-weight:600}
.exp-DIRECT{color:#d29922}.exp-EDGE_UNVERIFIED{color:#8b949e}.exp-UNKNOWN{color:#8b949e}
.tag{display:inline-block;background:#21262d;border-radius:4px;padding:1px 6px;font-size:11px;margin-right:4px}
.tag.crit{background:#3d1417;color:#f85149}.tag.warn{background:#3b2300;color:#d29922}
.find td{background:#12161d}
.foot{color:#8b949e;font-size:12px;margin-top:24px}
code{background:#21262d;padding:1px 5px;border-radius:4px}
"""


_CHECK_TAG = {OC.SERVES_SITE: " crit", OC.REFUSED: "", OC.UNREACHABLE: ""}


def html_doc(results: list[dict], elapsed: float | None = None,
             tool_version: str = "") -> str:
    """A self-contained HTML report (inline CSS, no scripts, no external loads).

    Everything from the remote host (host names, vendor names, cert names,
    reasons) is HTML-escaped at render, on top of the control-char stripping the
    parse path already applies. Safe to open in a browser or share.
    """
    import html as _html
    from w4f import exposure as _EXP

    def esc(v) -> str:
        return _html.escape(str(v), quote=True)

    exp = _EXP.summary(results)
    n = len(results)
    errors = sum(1 for r in results if r.get("error"))
    exposed = exp.get("ORIGIN_EXPOSED", 0)
    inconsistent = sum(1 for r in results if (r.get("exposure") or {}).get("inconsistent"))
    mismatch = sum(1 for r in results if r.get("cert_mismatch"))
    cert_bad = sum(1 for r in results
                   if (r.get("cert_health")
                       or _EXP.cert_health((r.get("tls") or {}).get("cert")
                                           or r.get("cert") or {})) in ("expired", "expiring"))
    cert_weak_n = sum(1 for r in results
                      if (r.get("cert_weak")
                          or _EXP.cert_weak_crypto((r.get("tls") or {}).get("cert")
                                                   or r.get("cert") or {})))
    origin_c = sum(len((r.get("exposure") or {}).get("origin_candidates") or []) for r in results)
    hdr_unver = sum(1 for r in results
                    if (r.get("attribution") or {}).get("header_mismatch"))

    def card(label, value, cls=""):
        return f'<div class="card {cls}"><div class="n">{value}</div><div class="l">{esc(label)}</div></div>'

    cards = "".join([
        card("hosts", n),
        card("protected", exp.get("PROTECTED", 0), "ok"),
        card("origin-exposed", exposed, "crit" if exposed else ""),
        card("inconsistent", inconsistent, "warn" if inconsistent else ""),
        card("cert mismatch", mismatch, "crit" if mismatch else ""),
        card("cert expiry", cert_bad, "crit" if cert_bad else ""),
        card("weak crypto", cert_weak_n, "crit" if cert_weak_n else ""),
        card("origin leads", origin_c, "crit" if origin_c else ""),
        card("cdn unverified", hdr_unver, "warn" if hdr_unver else ""),
        card("errors", errors, "warn" if errors else ""),
    ])
    check_counts = _check_counts(results)
    if check_counts:
        serving, unproven = (check_counts[s] for s in (OC.SERVES_SITE, OC.UNPROVEN))
        cards += (card("origins serving", serving, "crit" if serving else "")
                  + card("origins unproven", unproven, "warn" if unproven else ""))

    # Findings worth a human's eye, worst first.
    findings = []
    for r in sorted(results, key=lambda x: _risk_sort_key(x)):
        tags = _finding_tags(r)
        if not tags:
            continue
        findings.append(
            f'<tr class="find"><td>{esc(_hp(r))}</td><td>{tags}</td>'
            f'<td>{esc(_finding_detail(r))}</td></tr>')
    findings_html = (
        '<h2>Findings</h2><table><tr><th>Host</th><th>Flags</th><th>Detail</th></tr>'
        + "".join(findings) + "</table>") if findings else ""

    rows = []
    verified = any(map(verify_outcome, results))
    for r in sorted(results, key=lambda x: x.get("hostport", "")):
        seen = ""
        if verified:
            text = verify_text(r) or (verify_outcome(r) or ("-",))[0]
            seen = f"<td>{esc(text)}</td>"
        att = _attribution(r)
        edge = att.get("vendor") or att.get("state") or "-"
        if origin_only(r):
            edge = f"unknown ({(primary_match(r).get('vendor') or '?')})"
        state = (r.get("exposure") or {}).get("exposure", "")
        rows.append(
            f'<tr><td>{esc(_hp(r))}</td><td>{esc(edge)}</td>'
            f'<td class="exp-{esc(state)}">{esc(state)}</td>'
            f'<td>{esc(((r.get("tls") or {}).get("cert") or {}).get("issuer_org") or "-")}</td>{seen}</tr>')
    table = ('<h2>All hosts</h2><table><tr><th>Host</th><th>Edge</th>'
             '<th>Exposure</th><th>Cert issuer</th>' + ("<th>--verify</th>" if verified else "")
             + "</tr>" + "".join(rows) + "</table>")

    checks_html = also = ""
    if check_counts:
        also = (" Origin checks (--check-origin) sent one further GET to each address "
                "contacted, and describe what was seen from this vantage.")
        checks_html = (
            '<h2>Origin checks</h2><table><tr><th>Host</th><th>Address</th><th>Source</th>'
            '<th>State</th><th>Detail</th></tr>'
            + "".join(f'<tr><td>{esc(_hp(r))}</td><td>{esc(_check_where(c))}</td>'
                      f'<td>{esc(_check_source(c))}</td>'
                      f'<td><span class="tag{_CHECK_TAG.get(c.get("state"), " warn")}">'
                      f'{esc(c.get("state"))}</span></td><td>{esc(_check_detail(c))}</td></tr>'
                      for r in sorted(results, key=lambda x: x.get("hostport", ""))
                      for c in _origin_checks(r)) + "</table>")

    took = f" · {elapsed:.1f}s" if elapsed is not None else ""
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>w4f report</title><style>{_HTML_CSS}</style></head><body><div class="wrap">'
            f'<h1>w4f report</h1><p class="sub">{n} hosts{took} · '
            f'passive edge / exposure scan · w4f {esc(tool_version) or ""}</p>'
            f'<div class="cards">{cards}</div>{findings_html}{checks_html}{table}'
            f'<p class="foot">Passive scan (DNS + one TLS handshake + one GET). '
            f'Exposure and origin findings are leads to verify, not guarantees.{also}</p>'
            f'</div></body></html>')


def _risk_sort_key(r: dict):
    exp = r.get("exposure") or {}
    score = 0
    if r.get("cert_mismatch") or exp.get("exposure") == "ORIGIN_EXPOSED" \
            or exp.get("origin_candidates") \
            or OC.worst_state(_origin_checks(r)) == OC.SERVES_SITE:
        score = 0
    elif (exp.get("inconsistent") or r.get("block") or r.get("interception")
          or _attribution(r).get("header_mismatch")
          or r.get("cert_health") == "expired" or r.get("cert_weak") or filter_codes(r)
          or OC.unsettled_declared(_origin_checks(r))):
        score = 1
    elif r.get("error") or (r.get("tls") or {}).get("mtls"):
        score = 2
    else:
        score = 3
    return (score, r.get("hostport", ""))


def _finding_tags(r: dict) -> str:
    import html as _html
    from w4f import exposure as _EXP
    out = []
    exp = r.get("exposure") or {}
    if exp.get("exposure") == "ORIGIN_EXPOSED":
        out.append('<span class="tag crit">ORIGIN-EXPOSED</span>')
    if exp.get("origin_candidates"):
        out.append(f'<span class="tag crit">ORIGIN-CAND {len(exp["origin_candidates"])}</span>')
    if OC.unsettled_declared(_origin_checks(r)):
        out.append('<span class="tag warn">ORIGIN-UNPROVEN</span>')
    if exp.get("inconsistent"):
        out.append('<span class="tag warn">INCONSISTENT</span>')
    if r.get("cert_mismatch"):
        out.append('<span class="tag crit">CERT-MISMATCH</span>')
    _ch = r.get("cert_health") or _EXP.cert_health(
        (r.get("tls") or {}).get("cert") or r.get("cert") or {})
    if _ch == "expired":
        out.append('<span class="tag crit">CERT-EXPIRED</span>')
    elif _ch == "expiring":
        out.append('<span class="tag warn">CERT-EXPIRING</span>')
    _cw = r.get("cert_weak")
    if _cw is None:
        _cw = _EXP.cert_weak_crypto((r.get("tls") or {}).get("cert") or r.get("cert") or {})
    if _cw:
        out.append('<span class="tag crit">CERT-WEAK</span>')
    if (r.get("tls") or {}).get("mtls"):
        out.append('<span class="tag">mTLS</span>')
    if r.get("block"):
        out.append('<span class="tag crit">BLOCK ' + _html.escape(str((r["block"] or {}).get("vendor", ""))) + '</span>')
    if filter_codes(r):
        out.append('<span class="tag warn">REQUEST-FILTER</span>')
    if r.get("interception"):
        out.append('<span class="tag crit">INTERCEPTED</span>')
    if r.get("pin_caveat"):
        out.append('<span class="tag warn">UNVERIFIED-PIN</span>')
    if _attribution(r).get("header_mismatch"):
        out.append('<span class="tag warn">CDN-UNVERIFIED</span>')
    if ((r.get("tls") or {}).get("http") or {}).get("redirect_stopped"):
        out.append('<span class="tag warn">REDIRECT-STOPPED</span>')
    if r.get("error"):
        out.append('<span class="tag warn">ERROR</span>')
    return "".join(out)


def _finding_detail(r: dict) -> str:
    exp = r.get("exposure") or {}
    if exp.get("exposure") == "ORIGIN_EXPOSED":
        return exp.get("reason", "")
    if r.get("cert_mismatch"):
        pf = ", ".join(r["cert_mismatch"].get("presented_for") or [])
        return f"cert presented for: {pf}"
    if exp.get("origin_candidates"):
        c = exp["origin_candidates"][0]
        where = "A-record origin" if c.get("via") == "rrset" else "SAN sibling"
        return f"{where} {c.get('name')} -> {', '.join(c.get('ips') or [])}"
    if exp.get("inconsistent"):
        return "a sibling is protected: " + ", ".join(exp.get("protected_siblings") or [])
    hm = _attribution(r).get("header_mismatch")
    if hm:
        return (f"a header claims {hm}, but no IP is in {hm}'s published ranges "
                f"— cannot confirm {hm}'s edge (set header, misconfiguration, "
                f"or an uncommon edge IP such as BYOIP)")
    if r.get("error"):
        return str(r.get("error"))[:120]
    if r.get("pin_caveat"):
        return str(r["pin_caveat"])
    unproven = OC.unsettled_declared(_origin_checks(r))
    if unproven:
        return _check_summary(unproven)
    return "; ".join(_filter_text(r) or ())
