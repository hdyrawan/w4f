"""platform-sh — platforms vendor signature. See _template.py for the schema.

Platform.sh / Upsun. The router adds `x-platform-cluster` and
`x-platform-router`. Verified on a customer site (2026-12-30).
This is the host behind the edge, so it is reported as an origin.
"""

VENDOR = {'name': 'platform-sh', 'deployment': 'origin',
 'headers': {'x-platform-cluster': None, 'x-platform-router': None},
 'cname': r'\.platformsh\.site(?:\s|$)'}
