"""qiniu — cdn vendor signature. See _template.py for the schema.

Qiniu Cloud (七牛云) is a major Chinese CDN/object-storage provider.
Customers CNAME to `*.qiniudns.com` (Qiniu's DNS platform).
Observed on customer deployments.
"""

VENDOR = {'name': 'qiniu', 'deployment': 'cloud',
 'cname': r'(?:^|[\s.])(?:[a-z0-9-]+\.)?(?:qiniudns\.com|qiniucdn\.com)(?:\s|$)'}
