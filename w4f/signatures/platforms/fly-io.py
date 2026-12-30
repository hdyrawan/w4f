"""fly-io — platforms vendor signature. See _template.py for the schema.

Fly.io. The proxy answers `Server: Fly/<build>` with `fly-request-id` and
`Via: … fly.io`. Verified on a customer site (2026-12-30).
nets: registered to Fly.io (ARIN, RIPE), IPv4 and the 2a09:8280::/29
IPv6 block Fly serves its edge on.
"""

VENDOR = {'name': 'fly-io', 'deployment': 'cloud',
 'headers': {'server': r'^fly/', 'fly-request-id': None, 'via': r'\bfly\.io\b'},
 'cname': r'\.fly\.dev(?:\s|$)',
 'ptr': r'\.flyio\.net(?:\s|$)',
 'nets': [
  '66.241.112.0/20', '213.188.192.0/19',
  '2a09:8280::/29',
 ]}
