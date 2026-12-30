"""github — platforms vendor signature. See _template.py for the schema.

GitHub's own serving platform. Its responses carry `x-github-edge-region` plus
`x-github-request-id` and `Server: GitHub.com`. These appear on github.com AND
on GitHub Pages (github-pages is GitHub infrastructure fronted by Fastly), so
`github` is modelled as an ORIGIN/platform, not an edge: on a Pages host it is a
LAYER underneath the Fastly edge (never a rival to it), and on github.com — which
carries no third-party edge markers — it is the platform recognised when no edge
is. Gated on `x-github-edge-region` so it never fires on a host merely echoing
`Server: GitHub.com`. No nets (served from provider ranges, not GitHub-owned).
Verified on github.com (2026-12-30).
"""

VENDOR = {'name': 'github', 'deployment': 'origin',
 'headers': {'x-github-edge-region': None,
             'x-github-request-id': None,
             'server': r'^github\.com$'},
 # Gate on the distinctive edge header so this never fires on a Pages/Fastly
 # host (which sends server/x-github-request-id but NOT x-github-edge-region)
 # or on an unrelated host that merely sets `Server: GitHub.com`.
 'requires': [{'kind': 'header', 'name': 'x-github-edge-region'}]}
