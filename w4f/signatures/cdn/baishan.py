"""baishan — cdn vendor signature. See _template.py for the schema.

Baishan Cloud (白山云) is a Chinese edge cloud/CDN provider. Its GSLB /
routing domains are bsgslb.cn and bsclink.cn.
Observed on customer deployments.
"""

VENDOR = {'name': 'baishan', 'deployment': 'cloud',
 'cname': r'(?:^|[\s.])(?:bsgslb\.cn|bsclink\.cn)(?:\s|$)'}
