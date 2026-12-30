"""cloudbric — waf vendor signature. See _template.py for the schema.

Cloudbric (Penta Security). Block page is titled "Cloudbric … ERROR!" and says
"Your request was blocked by Cloudbric", linking cloudbric.zendesk.com.
Passively, protected hosts are delegated through Cloudbric's own CNAME domain
`cbricdns.com` (e.g. `cloud.<region>.<id>.v3-<ver>.cbricdns.com`); that
vendor-owned delegation domain is the passive signal, the block page the
--verify one. Verified 2026-12-30.
"""

VENDOR = {'name': 'cloudbric', 'deployment': 'cloud',
 'cname': r'(?:^|[\s.])cbricdns\.com(?:\s|$)',
 'block': {'body_any': ['your request was blocked by cloudbric',
                        'cloudbric help center'], 'priority': 45}}
