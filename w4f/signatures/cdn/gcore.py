"""gcore — cdn vendor signature. See _template.py for the schema.

Gcore (Gcore Labs), EU/RU edge/CDN/WAF provider. Customers CNAME to
`cl-****.gcdn.co` per Gcore's own docs ("Replace cl-****.gcdn.co with the
value specific to your account"); security vendors attribute gcdn.co to
Gcore Labs CDN.
Verified 2026-08-15: Gcore docs CNAME contract + domain ownership.
NOTE: Gcore publishes a CDN IP API (api.gcore.com/cdn/public-ip-list) but
the list is ~990 individual /32s that churn — not a stable netblock rule;
the CNAME carries the verdict.
Edge nodes name themselves in `x-id` / `x-id-fe` (`sg1-hw-edge-gc63`), seen on
customer sites (2026-12-30). The `-gc` suffix matters: another operator runs
the same software and its nodes end in a different code.
"""

VENDOR = {'name': 'gcore',
 'headers': {'x-id': r'-edge-gc\d+$', 'x-id-fe': r'-edge-gc\d+$'},
 'cname': r'(?:^|[\s.])[a-z0-9-]+\.gcdn\.co(?:\s|$)'}
