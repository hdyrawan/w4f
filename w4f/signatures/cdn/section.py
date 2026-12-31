"""section — cdn/edge vendor signature. See _template.py for the schema.

Section (section.io, now "CloudFlow") is an edge-compute / reverse-proxy
platform. Every request through CloudFlow gets a unique ``section-io-id``, and
the same value is copied into the RESPONSE and delivered to the client — so the
``section-io-id`` response header marks a Section-fronted host on an ordinary
GET, with no collision (the name is Section-specific).

Keyed on ``section-io-id`` ONLY. The richer debug headers
(``section-origin-status``, ``section-origin-time-seconds``) are returned solely
when the client sends a ``section-debug`` REQUEST header, so they are not passive
and are deliberately not used.

Source: https://www.section.io/docs/classic/guides/troubleshooting/section-io-id-header/
(verified 2026-12-31).
"""

VENDOR = {'name': 'section', 'deployment': 'cloud',
 'headers': {'section-io-id': None}}
