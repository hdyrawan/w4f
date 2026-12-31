r"""Catastrophic-backtracking (ReDoS) guard for the signature regexes.

w4f runs every vendor's CNAME/PTR/header/cookie regex over text the REMOTE host
controls (a CNAME chain, a reverse-DNS zone, header/cookie values). A hostile
target — w4f's exact use case — can return many long records, so a signature
regex with catastrophic backtracking hangs the scan. The classic shape was a
`(?:[a-z0-9-]+\.)*` subdomain prefix before a fixed suffix (redundant for
`re.search`, since the `(?:^|[\s.])` anchor already allows any prefix): akamai's
CNAME took ~500ms on one crafted input. This test fails if ANY signature regex
exceeds a generous time budget on a battery of pathological inputs.
"""
import re
import time

import pytest

from w4f.vendors import VENDORS

# generous ceiling: the fixed patterns run in <1ms; a backtracking one is 100ms+.
_BUDGET_S = 0.05


def _all_regexes():
    for name, meta in VENDORS.items():
        for f in ("header", "cname", "ptr", "server", "cert", "http2"):
            v = meta.get(f)
            if isinstance(v, str):
                yield name, f, v
            elif isinstance(v, dict):
                for hk, hv in v.items():
                    if isinstance(hv, str):
                        yield name, f"{f}:{hk}", hv
        for f in ("headers", "cookies"):
            for item in meta.get(f) or []:
                if isinstance(item, str):
                    yield name, f, item
        # block-page matcher: only `title` is a regex (body/head markers are
        # plain substring checks), and it runs over the attacker-controlled
        # <title> under --verify, so it is in scope for the same ReDoS guard.
        blk = meta.get("block")
        for rule in (blk if isinstance(blk, list) else [blk] if blk else []):
            if isinstance(rule, dict) and isinstance(rule.get("title"), str):
                yield name, "block:title", rule["title"]


# inputs crafted to provoke backtracking: long runs that ALMOST satisfy a
# subdomain/label/token pattern but never reach the anchoring suffix.
_PAYLOADS = [
    "a" * 6000,
    "a." * 3000,
    "a-b." * 1500,
    ("sub." * 2000) + "!",
    "0" * 6000,
    "-" * 6000,
    ("A" * 3000) + "=" + ("B" * 3000),
    "incap_ses" * 700,
    "TS" + "a" * 6000,
    ("eo." * 2000),
    ("a-" * 3000) + "x",
]


@pytest.mark.parametrize("name,field,pattern", list(_all_regexes()),
                         ids=lambda x: x if isinstance(x, str) else None)
def test_signature_regex_is_not_redos(name, field, pattern):
    cp = re.compile(pattern, re.I)
    for payload in _PAYLOADS:
        start = time.perf_counter()
        cp.search(payload)
        elapsed = time.perf_counter() - start
        assert elapsed < _BUDGET_S, (
            f"{name}/{field} took {elapsed*1000:.0f}ms on a {len(payload)}-char "
            f"input — catastrophic backtracking. Pattern: {pattern!r}")
