"""wpengine — platforms vendor signature. See _template.py for the schema.

WP Engine. Customers CNAME to `*.wpeproxy.com`, `*.wpengine.com` or
`*.wpenginepowered.com`. Verified on a customer site (2026-12-30).
nets: registered to WP Engine (ARIN).
"""

VENDOR = {'name': 'wpengine', 'deployment': 'cloud',
 'headers': {'x-powered-by': r'^wp engine'},
 'cname': r'\.(?:wpeproxy|wpengine|wpenginepowered)\.com(?:\s|$)',
 'runs_on': ['cloudflare'],
 'nets': [
  '141.193.213.0/24',
 ]}
