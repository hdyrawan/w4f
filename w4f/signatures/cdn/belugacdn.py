"""belugacdn — cdn vendor signature. See _template.py for the schema.

BelugaCDN. Edge answers `Server: Beluga` and sets a `beluga_request_trail`
cookie. Both are brand-specific. Verified 2026-12-30.
"""

VENDOR = {'name': 'belugacdn', 'deployment': 'cloud',
 'headers': {'server': r'^beluga(?:[ /]|$)'},
 'cookies': [r'^beluga_request_trail=']}
