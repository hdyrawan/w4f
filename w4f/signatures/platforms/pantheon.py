"""pantheon — platforms vendor signature. See _template.py for the schema.

Pantheon (Drupal and WordPress hosting). Answers with
`x-pantheon-styx-hostname`, served through Fastly; customers CNAME to
`*.pantheonsite.io`. Verified on two customer sites (2026-12-30).
nets: registered to Pantheon (ARIN).
"""

VENDOR = {'name': 'pantheon', 'deployment': 'cloud',
 'headers': {'x-pantheon-styx-hostname': None, 'x-styx-req-id': None},
 'cname': r'\.pantheonsite\.io(?:\s|$)|\.edge\.pantheon\.io(?:\s|$)',
 'runs_on': ['fastly'],
 'nets': [
  '23.185.0.0/24',
 ]}
