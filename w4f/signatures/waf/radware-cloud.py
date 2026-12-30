"""radware-cloud — waf vendor signature. See _template.py for the schema.

Radware Cloud (Cloud WAF / CDN / DDoS). Customers CNAME to
`<id>.v1.radwarecloud.net` or `*.radwarecloud.io`, and the edge answers
`Server: rdwr`. Radware delivers this through Amazon CloudFront for many
customers, so CloudFront headers appear on the same response — `runs_on`
keeps CloudFront as the carrier, not a rival. The on-prem AppWall appliance
is the separate `radware` signature.
Observed on customer sites (2026-12-30).
"""

VENDOR = {'name': 'radware-cloud', 'deployment': 'cloud',
 'runs_on': ['aws-cloudfront'],
 'headers': {'server': r'^rdwr$'},
 'cname': r'\.radwarecloud\.(?:net|io)(?:\s|$)',
 # `rdwr` is shared with on-prem Alteon/AppWall, so it is not cloud-specific:
 # the radwarecloud CNAME is required before this fires (rdwr only corroborates).
 'requires': [{'kind': 'cname', 're': r'\.radwarecloud\.(?:net|io)(?:\s|$)'}]}
