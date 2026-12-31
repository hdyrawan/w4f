#!/usr/bin/env python3
"""Generate docs/coverage.md from the live signature table.

The detection table is the source of truth; this renders it as an indexable
markdown page so a reader (or a search engine) can find whether a given CDN/WAF
is covered without reading source or running a scan. Deterministic: same table
→ byte-identical output, so a drift test can assert the committed page is fresh.

    python scripts/gen_coverage.py            # write docs/coverage.md
    python scripts/gen_coverage.py --check    # exit 1 if the file is stale

Emits w4f's OWN signature names only (never targets, hosts, or scan results),
so it stays within the repo's code-only rule.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from w4f.cli import _signature_rows  # noqa: E402
from w4f.vendors import VENDORS  # noqa: E402

DOC = pathlib.Path(__file__).resolve().parent.parent / "docs" / "coverage.md"

_ROLE_SECTIONS = [
    ("edge", "Edge", "Sits in front of the origin — a CDN, WAF, load balancer or "
                     "gateway in the request path."),
    ("add-on", "Add-on", "A bot-management or security add-on layered on the edge, "
                         "not a rival to it."),
    ("origin", "Origin", "The stack being fronted — object storage, PaaS or a "
                        "hosting provider. A directly-reachable origin is a "
                        "finding, never an edge."),
]


def render() -> str:
    rows = _signature_rows()
    by_role: dict[str, list[dict]] = {}
    for r in rows:
        by_role.setdefault(r["role"], []).append(r)

    out: list[str] = []
    out.append("# Detection coverage")
    out.append("")
    out.append(f"w4f passively identifies **{len(rows)} products** — CDNs, WAFs, "
               "load balancers, gateways, bot-management add-ons and origin "
               "platforms. Each row lists the product, its role in the request "
               "path, and the passive signals that carry its detection "
               "(`block` is observed only under `--verify`).")
    out.append("")
    out.append("This page is generated from the signature table by "
               "`scripts/gen_coverage.py`; a test keeps it in step. To check "
               "coverage from the CLI instead: `w4f --list-signatures` "
               "(or `--list-signatures json`).")
    out.append("")
    for key, title, blurb in _ROLE_SECTIONS:
        group = by_role.get(key, [])
        if not group:
            continue
        out.append(f"## {title} ({len(group)})")
        out.append("")
        out.append(f"{blurb}")
        out.append("")
        out.append("| Product | Signals |")
        out.append("|---|---|")
        for r in group:
            out.append(f"| {r['name']} | {', '.join(r['signals'])} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def main(argv: list[str]) -> int:
    text = render()
    if "--check" in argv:
        if not DOC.exists() or DOC.read_text(encoding="utf-8") != text:
            print("docs/coverage.md is stale — run: python scripts/gen_coverage.py",
                  file=sys.stderr)
            return 1
        print("docs/coverage.md is up to date.")
        return 0
    DOC.write_text(text, encoding="utf-8")
    print(f"wrote {DOC} ({len(VENDORS)} products)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
