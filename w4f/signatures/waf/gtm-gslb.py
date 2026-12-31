"""gtm-gslb — waf vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'gtm-gslb', 'deployment': 'on-prem',
 'cname': r'(?:^|[\s.])gtm-[a-z0-9-]+\.gtm-(?:i1d6|[a-z0-9]+)\.(?:com|net)(?:\s|$)'}
