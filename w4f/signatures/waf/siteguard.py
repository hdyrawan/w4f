"""siteguard — waf vendor signature. See _template.py for the schema.

SiteGuard Cloud Edition (EG Secure Solutions / JP-Secure, Japan; cloud WAF).
Customers CNAME to `<id>.waf.siteguardcloud.net` and the edge answers
`Server: siteguard`. Observed on customer sites (2026-12-30).
"""

VENDOR = {'name': 'siteguard', 'deployment': 'cloud',
 'headers': {'server': r'^siteguard'},
 'cname': r'\.siteguardcloud\.net(?:\s|$)'}
