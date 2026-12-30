"""comodo-cwatch — waf vendor signature. See _template.py for the schema.

Comodo cWatch WAF (Comodo CyberSecurity / Sectigo). The ruleset replaces the
Server banner with its SecServerSignature `Protected by COMODO WAF` on normal
responses. The phrase is unique; it is admin-toggleable, so absence does not
rule it out. Verified from Comodo's own documentation (2026-12-30).
"""

VENDOR = {'name': 'comodo-cwatch', 'deployment': 'cloud',
 'headers': {'server': r'protected by comodo waf'}}
