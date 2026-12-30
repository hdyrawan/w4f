"""aws-ec2 — cdn vendor signature. See _template.py for the schema.

Matches the public DNS name AWS gives an EC2 address: `compute-1` in
us-east-1, `<region>.compute` everywhere else. Load balancer addresses use the
same names, so this means "hosted on AWS", not "no load balancer".
"""

VENDOR = {'name': 'aws-ec2', 'deployment': 'origin',
 'ptr': '(?:^|\\s)ec2-[0-9a-f-]+\\.(?:compute-\\d+|[a-z0-9-]+\\.compute)\\.amazonaws\\.com'}
