"""indusface — waf vendor signature. See _template.py for the schema.

Indusface AppTrana (India; cloud WAF / CDN, Tata-backed — the edge also
stamps `x-tata-request-id`). Customers CNAME to `<host>.induscdn.com`.
Observed on customer bank sites (2026-12-30).
"""

VENDOR = {'name': 'indusface', 'deployment': 'cloud',
 'headers': {'x-tata-request-id': None},
 'cname': r'\.induscdn\.com(?:\s|$)'}
