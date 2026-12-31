"""ovh — platforms vendor signature. See _template.py for the schema.

OVHcloud hosting (VPS / dedicated / Public Cloud). The default reverse DNS for an
OVH address lives in OVH's own `ovh.net` zone — a VPS is `vps-<hex>.vps.ovh.net`,
other infrastructure `*.ovh.net`. Because the reverse zone for an IP is controlled
by whoever owns the IP, a `*.ovh.net` PTR means the address itself is OVH's, so
this is an origin (where a host RUNS, not what fronts it — a host behind a CDN
resolves to the CDN's address, not OVH's). A customer who sets a custom PTR simply
won't match (a false negative, never a false positive). No distinctive HTTP header
(the server string is whatever the customer runs).
"""

VENDOR = {'name': 'ovh', 'deployment': 'origin',
 'ptr': r'\.ovh\.net(?:\s|$)'}
