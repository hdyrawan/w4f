"""aws-elb — cdn vendor signature. See _template.py for the schema.

No PTR rule: a load balancer's address reverse-resolves to the same
`ec2-….compute.amazonaws.com` name as any EC2 instance, so that name cannot
show that a balancer is there. It is matched by `aws-ec2` instead.
"""

VENDOR = {'name': 'aws-elb', 'deployment': 'cloud',
 'headers': {'server': 'awselb/2\\.0'},
 'cname': r'(?:^|[\s.])[a-z0-9-]+\.elb\.amazonaws\.com(?:\s|$)'}
