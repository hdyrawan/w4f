"""framer — platforms vendor signature. See _template.py for the schema.

Framer sites. Answer `Server: Framer/<build>` with `framer-site-id`. Verified on
a customer site (2026-12-30).
nets: registered to Framer B.V. (RIPE).
"""

VENDOR = {'name': 'framer', 'deployment': 'cloud',
 'headers': {'server': r'^framer/', 'framer-site-id': None},
 'cname': r'\.framer\.(?:app|website)(?:\s|$)',
 'runs_on': ['aws-global-accelerator'],
 'nets': [
  '31.43.160.0/23',
 ]}
