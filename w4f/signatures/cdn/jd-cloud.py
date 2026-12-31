"""jd-cloud — cdn vendor signature. See _template.py for the schema.

JD Cloud (京东云), a customer-facing public cloud / CDN. Customers CNAME to
`*.jcloud-cdn.com` (Galileo, JD Cloud's CDN product), `*.jcloudlb.com` (JD Cloud
load balancer) or `*.gslb.qianxun.com` (JD's GSLB). The front end answers
`Server: Jdcloud-FE` and sets `x-jdcloud-requestid`, a service-generated response
header a caller cannot forge (the strongest signal — JD Cloud's own front end
stamps it). A live sweep found www.jdcloud.com reported UNKNOWN because the rule
only keyed on the two CDN/GSLB CNAMEs and missed the LB CNAME + these headers.
Observed on JD's own site and a Chinese business-news host.
"""

VENDOR = {'name': 'jd-cloud', 'deployment': 'cloud',
 'cname': r'(?:^|[\s.])(?:jcloud-cdn\.com|jcloudlb\.com|gslb\.qianxun\.com)(?:\s|$)',
 'headers': {'x-jdcloud-requestid': None, 'server': r'Jdcloud-FE'}}
