"""heroku — platforms vendor signature. See _template.py for the schema.

Heroku. The router adds `Via: 1.1 heroku-router` (`vegur` on the older one,
`spaces-router` in Private Spaces) and `Server: Heroku`; customers CNAME to
`*.herokudns.com`. Verified on customer sites (2026-12-30).
This is the host behind the edge, so it is reported as an origin.
"""

VENDOR = {'name': 'heroku', 'deployment': 'origin',
 'headers': {'server': r'^heroku$', 'via': r'\b(?:heroku-router|spaces-router|vegur)\b'},
 'cname': r'\.(?:herokudns|herokuapp)\.com(?:\s|$)'}
