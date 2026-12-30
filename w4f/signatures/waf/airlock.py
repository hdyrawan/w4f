"""airlock — waf vendor signature. See _template.py for the schema.

Ergon Airlock Gateway/WAF (common in EU/CH finance). Sets `al_sess` / `al_lb`
session cookies; its block page says "server detected a syntax error in your
request". The cookies are short, so they are a weak passive corroborator only —
the block-page body is the reliable signal. Verified 2026-12-30.
"""

VENDOR = {'name': 'airlock', 'deployment': 'on-prem',
 'block': {'body_any': ['server detected a syntax error in your request'],
           'priority': 46},
 'cookies': [r'^al_sess=', r'^al-sess=', r'^al_lb=']}
