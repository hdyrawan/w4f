"""shape-security — bot vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'shape-security', 'deployment': 'cloud', 'addon': True,
 'headers': {'x-shape-*': None, 'server': r'^shape\b'},
 'cookies': ['^shape_', '^__shape']}
