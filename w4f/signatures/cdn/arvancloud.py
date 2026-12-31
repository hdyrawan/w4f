"""arvancloud — cdn vendor signature. See _template.py for the schema."""

# nets: published at www.arvancloud.ir/en/ips.txt (2026-12-30).
VENDOR = {'name': 'arvancloud', 'deployment': 'cloud',
 'headers': {'server': 'arvancloud', 'x-arvan-request-id': None},
 'cname': r'(?:^|[\s.])(?:arvancdn|arvancloud)\.[a-z]{2,}(?:\s|$)',
 'ptr': r'(?:^|[\s.])(?:arvancdn|arvancloud)\.[a-z]{2,}(?:\s|$)',
 'nets': [
  '2.144.3.128/28', '37.32.16.0/27', '37.32.17.0/27', '37.32.18.0/27', '37.32.19.0/27',
  '78.157.36.112/28', '94.101.182.0/27', '94.101.183.0/28', '95.38.61.80/28',
  '178.131.120.48/28', '185.143.232.0/22', '185.215.232.0/22', '188.229.116.16/30',
  '193.24.119.0/29',
 ]}
