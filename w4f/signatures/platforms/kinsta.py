"""kinsta — platforms vendor signature. See _template.py for the schema.

Kinsta (WordPress hosting behind Cloudflare). Answers with `x-kinsta-cache` and
`ki-edge`. Verified on two customer sites (2026-12-30).
This is the host behind the edge, so it is reported as an origin.
"""

VENDOR = {'name': 'kinsta', 'deployment': 'origin',
 'headers': {'x-kinsta-cache': None, 'ki-edge': None},
 'cname': r'\.kinsta\.cloud(?:\s|$)'}
