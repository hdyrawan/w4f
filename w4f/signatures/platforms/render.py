"""render — platforms vendor signature. See _template.py for the schema.

Render. Answers with `rndr-id` and `x-render-origin-server`; customers CNAME to
`*.onrender.com`. Verified on a customer site (2026-12-30).
nets: registered to Render (ARIN).
"""

VENDOR = {'name': 'render', 'deployment': 'cloud',
 'headers': {'rndr-id': None, 'x-render-origin-server': None},
 'cname': r'\.onrender\.com(?:\s|$)',
 'runs_on': ['cloudflare'],
 'nets': [
  '216.24.57.0/24',
 ]}
