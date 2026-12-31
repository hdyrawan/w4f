"""tencent-cdn — cdn vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'tencent-cdn', 'deployment': 'cloud',
 'headers': {'server': 'tencent', 'x-cache-lookup': None},
 'cname': r'(?:^|[\s.])(?:[a-z0-9-]+\.)?(?:dnsv1\.com(?:\.cn)?|tencentcs\.com)(?:\s|$)|\.tcdn\.'}
