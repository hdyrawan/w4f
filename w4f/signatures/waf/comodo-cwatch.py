"""comodo-cwatch — waf vendor signature. See _template.py for the schema.

Comodo cWatch Web Security / Comodo Web Application Firewall (CWAF): a
ModSecurity-based WAF (sold both as a cloud WAF+CDN service and as a self-managed
ruleset on Apache/IIS/LiteSpeed/Nginx) that fronts the origin. Its
SecServerSignature directive rewrites the Server banner; the long form
"Protected by COMODO WAF" and the short token "CWAF" are both seen, and some
deployments additionally stamp `x-generator: CWAF`. All are Comodo-specific, so a
header match attributes the WAF over whatever origin (e.g. Drupal) sits behind it.

Provenance: "Protected by COMODO WAF" is from Comodo's own CWAF documentation and
is the exact string wafw00f's comodo plugin keys on. The short `Server: CWAF` and
`x-generator: CWAF` forms are observed in the wild (NOT in the docs and NOT in
wafw00f), so they rest on observation rather than vendor documentation. Verified
2026-12-31 (names only, per the code-only rule).

deployment unset: cWatch is sold both as a cloud service and a self-hosted
ruleset, so neither `cloud` nor `on-prem` fits (cf. the Imperva both-ways
precedent); role_of() still treats it as the edge, with the backend an origin
layer.
"""

VENDOR = {'name': 'comodo-cwatch',
          # header values are matched case-insensitively; all are Comodo-specific.
          # `comodo[ -]?waf\b` avoids a mid-word match (e.g. "Comodo Waffle").
          'headers': {'server': r'^cwaf$|comodo[ -]?waf\b', 'x-generator': r'^cwaf$'}}
