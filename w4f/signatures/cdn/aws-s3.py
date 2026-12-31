"""aws-s3 — cdn vendor signature. See _template.py for the schema.

Keys on the `Server: AmazonS3` token and the `s3…amazonaws.com` CNAME only.
NOT on `x-amz-request-id`: that header is returned by every S3-API-compatible
object store (MinIO, DigitalOcean Spaces, Wasabi, Ceph RADOS Gateway, …), so
presence-matching it attributed those to AWS S3 — a cross-vendor false positive
(the sibling aws-apigateway rejected `x-amzn-RequestId` for the same reason).
"""

VENDOR = {'name': 'aws-s3', 'deployment': 'origin',
 'headers': {'server': 'amazons3'},
 'cname': r'(?:^|[\s.])s3(?:[.-][a-z0-9.-]*)?\.amazonaws\.com(?:\s|$)'}
