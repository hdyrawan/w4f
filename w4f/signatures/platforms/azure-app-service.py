"""azure-app-service — platforms vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'azure-app-service', 'deployment': 'origin',
 'cookies': ['^ARRAffinity', '^ARRAffinitySameSite'],
 'cname': r'(?:^|[\s.])[a-z0-9-]+\.azurewebsites\.net(?:\s|$)'}
