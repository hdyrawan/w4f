"""merlin-cdn — cdn vendor signature. See _template.py for the schema.

Merlin CDN (Turkey). Edges answer `Server: MerlinCDN` and
`Via: HTTP/2.0 Merlin CDN`; customers CNAME to `*.merlincdn.net`.
Verified on two customer sites (2026-12-30).
"""

VENDOR = {'name': 'merlin-cdn', 'deployment': 'cloud',
 'headers': {'server': r'^merlincdn', 'via': r'merlin cdn'},
 'cname': r'\.merlincdn\.net(?:\s|$)'}
