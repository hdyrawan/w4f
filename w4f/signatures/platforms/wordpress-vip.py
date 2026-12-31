"""wordpress-vip — platforms vendor signature. See _template.py for the schema.

WordPress VIP (WP VIP) is Automattic's managed WordPress platform, served
off Akamai's edge. Its edge cache adds the `x-rq` response header whose
value names the serving POP (e.g. `sin1 0 40 9980` = Singapore, `lhr3` =
London) — per WordPress VIP's own docs. Customers CNAME to `*.go-vip.net`.
Observed on multiple customer deployments.
"""

# nets: registered to Automattic (ARIN); every VIP customer checked resolved here (2026-12-30).
VENDOR = {'name': 'wordpress-vip', 'deployment': 'cloud',
 'headers': {'x-powered-by': r'^wordpress vip',
             'x-rq': r'^[a-z]{3}\d+ \d+ \d+ \d+$'},
 'cname': r'(?:^|[\s.])[a-z0-9-]+\.go-vip\.net(?:\s|$)',
 'nets': [
  '192.0.66.0/24',
 ]}
