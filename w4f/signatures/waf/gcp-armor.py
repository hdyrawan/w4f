"""gcp-armor — waf vendor signature. See _template.py for the schema.

Cloud Armor adds no distinctive passive header. `x-goog-*` was removed (review):
it is emitted by Cloud Storage and most Google APIs, so it fingerprinted every
GCS-served object as a WAF (specificity check, AGENTS.md step 4). Only the
explicit Server token remains; use --verify for block-page evidence.
"""

VENDOR = {'name': 'gcp-armor', 'deployment': 'cloud', 'headers': {'server': 'gcloud|gfe.*armor'}}
