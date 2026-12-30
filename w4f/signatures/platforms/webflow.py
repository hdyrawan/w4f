"""webflow — platforms vendor signature. See _template.py for the schema.

Webflow hosting. Answers with `x-wf-region`; customers CNAME to
`cdn.webflow.com` or `proxy-ssl.webflow.com`. Verified on several customer
sites (2026-12-30). Traffic passes through Cloudflare.
nets: registered to Webflow (ARIN).
"""

VENDOR = {'name': 'webflow', 'deployment': 'cloud',
 'headers': {'x-wf-region': None},
 'cname': r'(?:^|[\s.])(?:cdn|proxy(?:-ssl)?(?:-geo)?(?:-\d+)?)\.webflow\.com(?:\s|$)',
 'runs_on': ['cloudflare', 'aws-global-accelerator'],
 'nets': [
  '198.202.211.0/24',
 ]}
