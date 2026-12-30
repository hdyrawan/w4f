"""cloudbric — waf vendor signature. See _template.py for the schema.

Cloudbric (Penta Security). Block page is titled "Cloudbric … ERROR!" and says
"Your request was blocked by Cloudbric", linking cloudbric.zendesk.com.
Verified 2026-12-30. Block-page / --verify path.
"""

VENDOR = {'name': 'cloudbric', 'deployment': 'cloud',
 'block': {'body_any': ['your request was blocked by cloudbric',
                        'cloudbric help center'], 'priority': 45}}
