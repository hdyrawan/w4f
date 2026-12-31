"""baffinbay — waf vendor signature. See _template.py for the schema.

Baffin Bay Networks (Stockholm, 2017) is a cloud WAF + DDoS-mitigation service
delivered through an HTTP reverse proxy; its ingress answers `Server:
baffin-bay-inlet`. The token is vendor-exclusive (no other product emits it), so
— like f5-distributed-cloud's `volt-adc` — a header-only match is a confident
edge attribution, not a weak tie, hence the weight bump. Sourced from the
vendor's own product docs (baffinbay.com / docs.baffinbay.com). Verified
2026-12-31 (names only, per the code-only rule).

deployment cloud: a hosted reverse-proxy edge in front of the customer origin.
"""

VENDOR = {'name': 'baffinbay', 'deployment': 'cloud',
          'headers': {'server': r'^baffin-bay-inlet$'},
          # vendor-exclusive header → confident attribution (cf. f5-distributed-cloud)
          'weights': {'headers': 20}}
