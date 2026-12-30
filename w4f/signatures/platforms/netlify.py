"""netlify — platforms vendor signature. See _template.py for the schema.

Netlify. Edges answer `Server: Netlify` with `x-nf-request-id` and a
`Cache-Status: "Netlify Edge"` entry; customers CNAME to `*.netlify.app` or
`*.netlifyglobalcdn.com`. Verified on many customer sites (2026-12-30).
Its public addresses belong to AWS Global Accelerator and EC2, hence `runs_on`
and no `nets`.
"""

VENDOR = {'name': 'netlify', 'deployment': 'cloud',
 'headers': {'server': r'^netlify$', 'x-nf-request-id': None, 'cache-status': r'netlify edge'},
 'cname': r'\.netlify\.(?:app|com)(?:\s|$)|\.netlifyglobalcdn\.com(?:\s|$)',
 'runs_on': ['aws-global-accelerator']}
