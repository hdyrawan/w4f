"""aws-apigateway — gateways vendor signature. See _template.py for the schema.

AWS API Gateway stamps a service-generated extended-request-id header on every
response: REST APIs use ``x-amz-apigw-id``, HTTP APIs use ``apigw-requestid``.
API Gateway generates both and a caller cannot override them, and the ``apigw-*``
/ ``x-amz-*`` header-name prefixes are reserved (they can't be set via response
parameter mapping) — so either header is a specific, un-spoofable marker.

Do NOT key on ``x-amzn-RequestId``: a client can supply/override it and it is
shared with Lambda function URLs and other AWS services — it identifies nothing.

``deployment: origin`` on purpose. API Gateway fronts the app's OWN Lambda /
microservice back end; it is not a CDN edge. An edge-optimized REST API sits
behind CloudFront, so a host can legitimately carry both ``x-amz-cf-id`` and
``x-amz-apigw-id`` — CloudFront is the edge and API Gateway a layer beneath it.
Keying this as origin (role_of) keeps a weak header-only match from tying the
real CloudFront edge down below the ambiguity floor (AGENTS.md trap #12).

Source: https://repost.aws/knowledge-center/collect-api-gateway-extended-request-ids
and https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html
(verified 2026-12-31).
"""

VENDOR = {'name': 'aws-apigateway', 'deployment': 'origin',
 'headers': {'x-amz-apigw-id': None, 'apigw-requestid': None}}
