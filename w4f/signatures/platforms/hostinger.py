"""hostinger — platforms vendor signature. See _template.py for the schema.

Hostinger (shared hosting) and its hCDN edge. Customers CNAME to
`<host>.cdn.hstgr.net`; the edge answers `Server: hcdn` with
`x-hcdn-request-id` / `x-hcdn-cache-status`, and the control panel stamps
`platform: hostinger` and `panel: hpanel`. The CNAME and the `x-hcdn-*`
headers are specific; `platform` / `panel` are matched on their value.
Observed on customer sites (2026-12-30).
"""

VENDOR = {'name': 'hostinger', 'deployment': 'cloud',
 'headers': {'server': r'^hcdn$', 'x-hcdn-request-id': None,
             'x-hcdn-cache-status': None, 'platform': r'^hostinger$',
             'panel': r'^hpanel$'},
 'cname': r'\.hstgr\.net(?:\s|$)'}
