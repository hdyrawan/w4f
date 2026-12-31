"""pepyaka — platforms vendor signature. See _template.py for the schema."""

# nets: registered to Wix.com (RIPE) (2026-12-30).
VENDOR = {'name': 'pepyaka',
 'headers': {'server': 'pepyaka', 'x-wix-request-id': None},
 'cname': r'(?:^|[\s.])(?:wix\.com|wixdns\.net)(?:\s|$)',
 'nets': [
  '185.230.60.0/22',
 ]}
