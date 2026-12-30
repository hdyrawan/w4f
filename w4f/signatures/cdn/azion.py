"""azion — cdn vendor signature. See _template.py for the schema.

Azion (Brazilian edge computing / CDN) stamps `x-azion-request-id` and
`x-azion-edge-location` headers on edge responses (prefix rule `x-azion-*`).
Delivery is delegated through Azion's own CNAME domain `azioncdn.net`
(e.g. `<id>.ha.azioncdn.net`), a vendor-owned delegation domain and the
strongest passive signal. Observed on customer deployments.
NOTE: the `security=true` cookie Azion's Edge Firewall sets is NOT used as
a signal — the name is too generic to stand alone.
"""

VENDOR = {'name': 'azion', 'deployment': 'cloud',
 'headers': {'x-azion-*': None},
 'cname': r'(?:^|[\s.])azioncdn\.net(?:\s|$)'}
