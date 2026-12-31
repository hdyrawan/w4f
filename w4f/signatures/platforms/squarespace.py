"""squarespace — platforms vendor signature. See _template.py for the schema."""

# nets: registered to Squarespace (ARIN); its documented custom-domain addresses (2026-12-30).
VENDOR = {'name': 'squarespace', 'deployment': 'cloud',
 'headers': {'server': 'squarespace'},
 'cname': r'(?:^|[\s.])(?:[a-z0-9-]+\.)?squarespace\.com(?:\s|$)',
 'nets': [
  '198.49.23.0/24', '198.185.159.0/24',
 ]}
