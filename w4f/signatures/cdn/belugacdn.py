"""belugacdn — cdn vendor signature. See _template.py for the schema.

BelugaCDN. Its edge answers `Server: Beluga` on some builds and `Server:
NuCDN/<ver>` on others, stamps `x-beluga-*` trace headers (x-beluga-cache-status,
x-beluga-node, x-beluga-trace, ...), and sets a `beluga_request_trail` cookie.
All are brand-specific. Verified 2026-12-30.
"""

VENDOR = {'name': 'belugacdn', 'deployment': 'cloud',
 'headers': {'server': r'^(?:beluga|nucdn)(?:[ /]|$)', 'x-beluga-*': None},
 'cookies': [r'^beluga_request_trail=']}
