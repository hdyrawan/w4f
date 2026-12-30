"""acquia — platforms vendor signature. See _template.py for the schema.

Acquia Cloud (Drupal hosting). Answers with `x-ah-environment`. Verified on a
customer site (2026-12-30).
This is the host behind the edge, so it is reported as an origin.
"""

VENDOR = {'name': 'acquia', 'deployment': 'origin',
 'headers': {'x-ah-environment': None},
 'cname': r'\.acquia-sites\.com(?:\s|$)'}
