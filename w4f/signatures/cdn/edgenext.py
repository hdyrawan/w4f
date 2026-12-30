"""edgenext — cdn vendor signature. See _template.py for the schema.

EdgeNext (global CDN). An accelerated domain is delegated through EdgeNext's
own CNAME domain `edgenextcname.com` (the console auto-generates the target,
e.g. `<hash>.edgenext.com.cname.edgenextcname.com`). That delegation domain is
EdgeNext-owned by construction, so the CNAME is the strong, distinctive signal.
Observed 2026-12-30.
"""

VENDOR = {'name': 'edgenext', 'deployment': 'cloud',
 'cname': r'(?:^|[\s.])edgenextcname\.com(?:\s|$)'}
