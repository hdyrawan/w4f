"""google-cloud-run — gateways vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'google-cloud-run', 'deployment': 'cloud',
 'headers': {'x-cloud-trace-context': None},
 'cname': r'(?:^|[\s.])run\.app(?:\s|$)',
 'ptr': r'(?:^|[\s.])run\.app(?:\s|$)'}
