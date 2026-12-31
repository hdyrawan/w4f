"""azure-api-management — gateways vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'azure-api-management', 'deployment': 'cloud', 'headers': {'ocp-apim-*': None}, 'cname': r'(?:^|[\s.])[a-z0-9-]+\.azure-api\.net(?:\s|$)'}
