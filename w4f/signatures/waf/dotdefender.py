"""dotdefender — waf vendor signature. See _template.py for the schema.

dotDefender (Applicure). Blocked responses carry the unique header
`X-dotDefender-denied` and a body saying "dotDefender Blocked Your Request".
The header name is unique, so presence is very low false-positive; it appears
on the refusal response. Verified from the nmap http-waf-fingerprint marker
and Applicure docs (2026-12-30).
"""

VENDOR = {'name': 'dotdefender', 'deployment': 'on-prem',
 'block': {'body_any': ['dotdefender blocked your request',
                        'applicure'], 'priority': 44},
 'headers': {'x-dotdefender-denied': None}}
