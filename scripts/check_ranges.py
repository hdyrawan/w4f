#!/usr/bin/env python3
"""Compare the vendor IP ranges in w4f/signatures with what vendors publish.

Maintainer tool: w4f itself never downloads anything. Run it before a release.

    python scripts/check_ranges.py            # report drift, exit 1 if any
    python scripts/check_ranges.py fastly     # one vendor, with its full list
"""

from __future__ import annotations

import ipaddress
import json
import pathlib
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from w4f.vendors import VENDORS  # noqa: E402

AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"


def _aws(service: str):
    def parse(text: str) -> list[str]:
        d = json.loads(text)
        return ([p["ip_prefix"] for p in d["prefixes"] if p["service"] == service]
                + [p["ipv6_prefix"] for p in d["ipv6_prefixes"] if p["service"] == service])
    return parse


def _keys(*keys: str):
    # a missing key raises, so a changed format is not mistaken for removed ranges
    return lambda text: [p for k in keys for p in json.loads(text)[k]]


# vendor -> (URLs, parser). Azure Front Door is missing because its service tag
# file has a dated URL; vendors with registered ranges have nothing to poll.
SOURCES = {
    "cloudflare": (["https://www.cloudflare.com/ips-v4",
                    "https://www.cloudflare.com/ips-v6"], str.split),
    "fastly": (["https://api.fastly.com/public-ip-list"],
               _keys("addresses", "ipv6_addresses")),
    "aws-cloudfront": ([AWS], _aws("CLOUDFRONT")),
    "aws-global-accelerator": ([AWS], _aws("GLOBALACCELERATOR")),
    "imperva": (["https://my.imperva.com/api/integration/v1/ips"],
                _keys("ipRanges", "ipv6Ranges")),
    "cdn77": (["https://prefixlists.tools.cdn77.com/public_lmax_prefixes.json"],
              lambda t: [p["prefix"] for p in json.loads(t)["prefixes"]]),
    "arvancloud": (["https://www.arvancloud.ir/en/ips.txt"], str.split),
    "github-pages": (["https://api.github.com/meta"], _keys("pages")),
}


def _collapse(prefixes) -> set[str]:
    nets = [ipaddress.ip_network(p) for p in prefixes]
    return {str(n) for v in (4, 6)
            for n in ipaddress.collapse_addresses(x for x in nets if x.version == v)}


def published(vendor: str) -> set[str]:
    urls, parse = SOURCES[vendor]
    found: list[str] = []
    for url in urls:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            found += parse(resp.read().decode())
    if not found:
        raise ValueError("the published list is empty")
    return _collapse(found)


def main(argv: list[str]) -> int:
    unknown = [v for v in argv if v not in SOURCES]
    if unknown:
        print(f"no published source for: {', '.join(unknown)}", file=sys.stderr)
        return 2
    vendors = argv or list(SOURCES)

    def check(vendor: str):
        try:
            return published(vendor)
        except Exception as e:  # network or format change: report, keep going
            return e

    failed = False
    with ThreadPoolExecutor(8) as pool:
        for vendor, live in zip(vendors, pool.map(check, vendors)):
            if isinstance(live, Exception):
                print(f"{vendor}: could not check ({live})")
                failed = True
                continue
            ours = _collapse(VENDORS[vendor].get("nets", []))
            added, removed = sorted(live - ours), sorted(ours - live)
            print(f"{vendor}: " + ("up to date" if not (added or removed) else
                                   f"+{len(added)} -{len(removed)}"))
            for sign, nets in (("+", added), ("-", removed)):
                for net in nets:
                    print(f"  {sign} {net}")
            if argv:
                print("  published:", " ".join(sorted(live)))
            failed = failed or bool(added or removed)
    print("azure-frontdoor: check by hand (service tags AzureFrontDoor.Frontend "
          "and .FirstParty)")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
