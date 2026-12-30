"""prophaze — waf vendor signature. See _template.py for the schema.

Prophaze (Kubernetes WAF / CDN security platform). Onboarding is a CNAME change:
the protected host is delegated to a per-application name under Prophaze's own
`kubewaf.com` domain (docs use `<app>.kubewaf.com`; a DDoS-protected entry such
as `ddospro.kubewaf.com` was observed). That vendor-owned delegation domain is
the distinctive passive signal. Observed 2026-12-30.
"""

VENDOR = {'name': 'prophaze', 'deployment': 'cloud',
 'cname': r'(?:^|[\s.])kubewaf\.com(?:\s|$)'}
