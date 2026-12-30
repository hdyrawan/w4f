"""wordpress-com — platforms vendor signature. See _template.py for the schema.

WordPress.com hosting. The edge adds `x-ac` naming its location, such as
`18.sin _atomic_bur MISS`. Verified on a customer site (2026-12-30).
nets: registered to Automattic (ARIN); holds the custom-domain addresses.
"""

VENDOR = {'name': 'wordpress-com', 'deployment': 'cloud',
 'headers': {'x-ac': r'^\d+\.[a-z]{3}\b'},
 'nets': [
  '192.0.78.0/23',
 ]}
