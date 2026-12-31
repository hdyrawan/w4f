"""aws-waf — cdn vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'aws-waf',
 # CloudFront-fronted AWS WAF: a 403 with CloudFront's generic error title.
 # "Request blocked." is what separates a WAF BLOCK from an ordinary
 # CloudFront 4xx ("Bad request.", "The distribution ...") — the title alone
 # would mislabel every CloudFront error as a WAF.
 'block': {'title': r'the request could not be satisfied',
           'body': ['request blocked'], 'priority': 70}, 'deployment': 'cloud',
 'product_of': ['aws-cloudfront', 'aws-elb'],
 'headers': {'x-amz-id': None,
             'x-blocked-by-waf': 'awsmanagedrules|blocked_by_custom_response',
             '_status': '403',
             'x-cache': '^error from cloudfront$'},
 # AWS ALB stickiness cookies are UPPERCASE (AWSALB, AWSALBCORS, AWSALBAPP):
 # case-insensitive, and no trailing '=' so the CORS/APP variants match too.
 # Load-bearing only alongside the WAF/CloudFront `requires` gate below.
 'cookies': ['(?i)^aws\\.?alb'],
 'requires': [[{'kind': 'header', 'name': '_status', 're': '403'},
               {'kind': 'header', 'name': 'x-cache', 're': 'error from cloudfront'}],
              {'kind': 'header', 'name': 'x-amz-id'},
              {'kind': 'header', 'name': 'x-blocked-by-waf'}]}
