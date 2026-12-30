"""aws-elb — cdn vendor signature. See _template.py for the schema.

The `compute.amazonaws.com` PTR (region-less form used outside us-east-1)
is deliberately attributed here, per AGENTS.md trap #4 (EC2/ELB PTRs are
`aws-elb`; only `compute-N` is `aws-ec2`). It is PTR-weight (15) evidence,
below the 30 floor, so it can never produce a confident edge claim alone.
"""

VENDOR = {'name': 'aws-elb', 'deployment': 'cloud',
 'headers': {'server': 'awselb/2\\.0'},
 'cname': 'elb\\.amazonaws\\.com',
 'ptr': 'compute\\.amazonaws\\.com'}
