"""aws-app-runner — gateways vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'aws-app-runner', 'deployment': 'cloud',
 'headers': {'x-app-runner-region': None},
 'cname': r'(?:^|[\s.])awsapprunner\.com(?:\s|$)',
 'ptr': r'(?:^|[\s.])awsapprunner\.com(?:\s|$)'}
