"""aws-s3 — cdn vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'aws-s3', 'deployment': 'origin',
 'headers': {'server': 'amazons3', 'x-amz-request-id': None},
 'cname': r'\.s3[.-][^\s]*\.amazonaws\.com'}
