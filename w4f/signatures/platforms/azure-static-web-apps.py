"""azure-static-web-apps — platforms vendor signature. See _template.py.

Azure Static Web Apps. A site is served from Microsoft's product domain
`*.azurestaticapps.net` (e.g. `<name>.<region-n>.azurestaticapps.net`), and a
custom domain CNAMEs to that host. Distinct from azure-frontdoor and
azure-app-service. The vendor-owned delegation domain is the signal.
Observed 2026-12-30.
"""

VENDOR = {'name': 'azure-static-web-apps', 'deployment': 'cloud',
 'cname': r'(?:^|[\s.])azurestaticapps\.net(?:\s|$)'}
