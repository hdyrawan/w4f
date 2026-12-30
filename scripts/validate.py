#!/usr/bin/env python3
"""Check a w4f scan for attribution weaknesses and conflicts — fully offline.

Maintainer / user tool. It makes NO network calls and contacts NO third-party
service (w4f's non-goals forbid whois-bulk / enrichment APIs, and this honours
that): it reasons only over a w4f `--json` file you already produced.

Two things it reports, both aimed at finding where an attribution might be wrong:

  1. Self-contained consistency (default). For every host w4f attributed to an
     edge, it inspects the evidence w4f itself recorded and flags:
       - WEAK-ONLY — the attribution rests only on spoofable classes (a header
         or cookie), with no netblock/cname/cert behind it. These are the ones
         to verify.
       - CONFLICT  — a DIFFERENT vendor matched on a strong class (netblock,
         cname or cert) than the one w4f attributed. A real disagreement in the
         evidence, worth a look.

  2. Independent ownership (optional, --owners FILE). You bring the independent
     signal: a CSV of `ip,owner` lines that YOU produced however you like (your
     own RDAP/whois, a BGP table, an internal IPAM export). This script only
     joins it — it never looks anything up. It then reports how often the edge
     w4f named agrees with who actually owns the resolved IP's network, which is
     most meaningful for the WEAK-ONLY hosts (there the owner is a genuinely
     independent second opinion).

Usage:
    python scripts/validate.py scan.json
    python scripts/validate.py scan.json --conflicts         # only problems
    python scripts/validate.py scan.json --owners owners.csv # independent join
"""
from __future__ import annotations

import csv
import json
import sys

STRONG = {"netblock", "cname", "cert", "ptr"}     # hard-to-spoof evidence classes
WEAK = {"headers", "cookies"}                       # spoofable

# owner-string substring -> coarse vendor family, for the optional --owners join.
_OWNER_VENDOR = {
    "cloudflare": "cloudflare", "akamai": "akamai", "fastly": "fastly",
    "amazon": "aws", "aws": "aws", "google": "google", "microsoft": "azure",
    "azure": "azure", "incapsula": "imperva", "imperva": "imperva",
    "sucuri": "sucuri", "fly.io": "fly", "fly, inc": "fly", "vercel": "vercel",
    "netlify": "netlify", "github": "github", "automattic": "wordpress",
    "alibaba": "aliyun", "tencent": "tencent", "radware": "radware",
    "bunny": "bunny", "stackpath": "stackpath", "edgio": "edgio",
}

_FAMILIES = ("aws", "azure", "google", "cloudflare", "akamai", "fastly",
             "imperva", "sucuri", "fly", "vercel", "netlify", "github",
             "aliyun", "tencent", "radware", "bunny", "stackpath", "edgio")


def family(name: str) -> str:
    n = (name or "").lower()
    for key in _FAMILIES:
        if n.startswith(key) or key in n:
            return key
    return n


def owner_family(owner: str) -> str | None:
    o = (owner or "").lower()
    for sub, vendor in _OWNER_VENDOR.items():
        if sub in o:
            return vendor
    return None


def edge_hosts(results: list) -> list:
    out = []
    for r in results:
        if not isinstance(r, dict):
            continue
        att = r.get("attribution") or {}
        if att.get("state") == "ATTRIBUTED" and att.get("role") == "edge" and att.get("vendor"):
            out.append(r)
    return out


def consistency(r: dict) -> tuple[str, str]:
    """Return (flag, detail): '', 'WEAK-ONLY' or 'CONFLICT'."""
    att = r["attribution"]
    vendor = att["vendor"]
    basis = set(att.get("basis") or [])
    # strong evidence for a DIFFERENT vendor anywhere in the verdict?
    for m in r.get("verdict") or []:
        if family(m.get("vendor")) != family(vendor) and (set(m.get("categories") or []) & STRONG):
            return "CONFLICT", (f"{m['vendor']} matched on "
                                f"{sorted(set(m['categories']) & STRONG)}")
    if not (basis & STRONG):
        return "WEAK-ONLY", f"attributed on {sorted(basis) or ['?']} only"
    return "", ""


def load_owners(path: str) -> dict:
    owners = {}
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.reader(f):
            if len(row) >= 2 and row[0].strip() and not row[0].lstrip().startswith("#"):
                owners[row[0].strip()] = row[1].strip()
    return owners


def main(argv: list) -> int:
    args = [a for a in argv if not a.startswith("-")]
    conflicts_only = "--conflicts" in argv
    owners_path = None
    for a in argv:
        if a.startswith("--owners="):
            owners_path = a.split("=", 1)[1]
    if "--owners" in argv:
        i = argv.index("--owners")
        if i + 1 < len(argv):
            owners_path = argv[i + 1]
            args = [a for a in args if a != owners_path]
    if not args:
        print(__doc__)
        return 2

    results = json.loads(open(args[0], encoding="utf-8").read())
    if not isinstance(results, list):
        print("expected a w4f --json array", file=sys.stderr)
        return 2
    edges = edge_hosts(results)

    weak = conflict = clean = 0
    rows = []
    for r in edges:
        flag, detail = consistency(r)
        if flag == "WEAK-ONLY":
            weak += 1
        elif flag == "CONFLICT":
            conflict += 1
        else:
            clean += 1
        if flag or not conflicts_only:
            rows.append((flag or "ok", r.get("hostport", ""),
                         r["attribution"]["vendor"], detail))

    print(f"edge-attributed hosts: {len(edges)}")
    print(f"  strong-backed:   {clean}")
    print(f"  WEAK-ONLY:       {weak}   (spoofable evidence only — verify these)")
    print(f"  CONFLICT:        {conflict}   (strong evidence names another vendor)")
    print()
    for flag, hp, vendor, detail in rows:
        print(f"  {flag:9} {hp:36} w4f={vendor:16} {detail}")

    if owners_path:
        owners = load_owners(owners_path)
        print(f"\n-- independent ownership join ({len(owners)} owner rows supplied) --")
        checked = agree = w_checked = w_agree = 0
        for r in edges:
            ip = (r.get("ips") or [None])[0]
            owner = owners.get(ip or "")
            if not owner:
                continue
            got = owner_family(owner)
            exp = family(r["attribution"]["vendor"])
            ok = got is not None and (got == exp or got in exp or exp in got)
            checked += 1
            agree += ok
            weak_only = consistency(r)[0] == "WEAK-ONLY"
            if weak_only:
                w_checked += 1
                w_agree += ok
            if not ok:
                print(f"  MISMATCH {r.get('hostport',''):36} "
                      f"w4f={r['attribution']['vendor']:16} owner={owner[:30]}")
        if checked:
            print(f"  agree with owner: {agree}/{checked} ({100*agree/checked:.0f}%)")
        if w_checked:
            print(f"  of WEAK-ONLY hosts (independent check): "
                  f"{w_agree}/{w_checked} ({100*w_agree/w_checked:.0f}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
