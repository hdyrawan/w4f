"""google-cloud — platforms vendor signature. See _template.py for the schema.

Google Cloud hosting. Every customer address, VM or load balancer, resolves
back to `*.bc.googleusercontent.com`, and Google's load balancer adds
`Via: 1.1 google` even when another CDN sits in front. Both say where a host
runs, not what fronts it, so this is an origin. Google's own front end is
`google-gfe`.
"""

VENDOR = {'name': 'google-cloud', 'deployment': 'origin',
 'headers': {'via': r'(?:^|,\s*)1\.1 google(?:,|$)'},
 'ptr': r'\.bc\.googleusercontent\.com(?:\s|$)'}
