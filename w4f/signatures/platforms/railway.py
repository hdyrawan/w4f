"""railway — platforms vendor signature. See _template.py for the schema.

Railway. The edge answers `Server: railway-hikari` (or `railway-edge`) with
`x-railway-request-id`; customers CNAME to `*.up.railway.app`, per Railway's
documentation (2026-12-30).
nets: registered to Railway for this edge (ARIN, RLWY-HIKARI-01).
"""

VENDOR = {'name': 'railway', 'deployment': 'cloud',
 'headers': {'server': r'^railway-', 'x-railway-request-id': None, 'x-railway-edge': None},
 'cname': r'\.railway\.app(?:\s|$)',
 'nets': [
  '69.46.46.0/24',
 ]}
