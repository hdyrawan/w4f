"""vercel — gateways vendor signature. See _template.py for the schema."""

# nets: each /24 is registered to Vercel (ARIN) (2026-12-30).
VENDOR = {'name': 'vercel', 'deployment': 'cloud',
 'headers': {'x-vercel-id': None, 'x-vercel-cache': None, 'server': 'vercel'},
 'cname': r'\.vercel\.app(?:\s|$)|\.vercel-dns(?:-\d+)?\.com(?:\s|$)',
 'runs_on': ['aws-global-accelerator', 'cloudflare'],
 'nets': [
  '64.29.17.0/24', '64.239.109.0/24', '64.239.123.0/24', '66.33.60.0/24',
  '76.76.21.0/24', '216.150.1.0/24', '216.150.16.0/24', '216.198.79.0/24',
 ]}
