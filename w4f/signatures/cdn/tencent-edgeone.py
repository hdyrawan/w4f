r"""tencent-edgeone — cdn vendor signature. See _template.py for the schema.

Tencent Cloud EdgeOne (腾讯云边缘安全加速). Delivery CNAMEs end in
eo.dnse\d+.com (dnse2/dnse4 observed) or dnsv1.com(.cn); edge nodes name
themselves `edgeone`/`tencent` in Server, and the edge stamps eo-log-uuid /
eo-cache-status headers. The dnse\d+ form (v0.1.43) covers dnse2 as well as
dnse4. (An earlier `edgeone\.<anything>` CNAME alternative was removed — it was
anchored only to the literal label `edgeone`, not to a Tencent-owned domain, so
it matched any `edgeone.<customer-domain>` and produced a confident HARD-category
false positive. It covered no real positive the two kept alternatives do not.)
"""

VENDOR = {'name': 'tencent-edgeone', 'deployment': 'cloud',
 'headers': {'eo-log-uuid': None, 'eo-cache-status': None, 'server': 'edgeone|tencent'},
 'cname': r'(?:^|[\s.])(?:eo\.dnse\d+\.com|dnsv1\.com(?:\.cn)?)(?:\s|$)',
 'ptr': r'(?:^|[\s.])dnse\d+\.com(?:\s|$)'}
