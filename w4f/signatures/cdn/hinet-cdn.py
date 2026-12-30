"""hinet-cdn — cdn vendor signature. See _template.py for the schema.

HiNet CDN (Chunghwa Telecom, Taiwan). Customers CNAME to
`<name>.cdn.hinet.net` and the edge answers `Server: hinetcdn`. The `cdn.`
label matters: a bare `hinet.net` name is just Chunghwa ISP hosting, not the
CDN. Observed on Taiwanese financial sites (2026-12-30).
"""

VENDOR = {'name': 'hinet-cdn', 'deployment': 'cloud',
 'headers': {'server': r'^hinetcdn$'},
 'cname': r'\.cdn\.hinet\.net(?:\s|$)'}
