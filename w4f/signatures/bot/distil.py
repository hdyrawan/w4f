"""distil — bot vendor signature. See _template.py for the schema.

Imperva (Distil Networks) Advanced Bot Protection. Challenge page carries the
distinctive `distilCaptchaForm` / `distilCallbackGuard` identifiers and the
distilnetworks.com anomaly image. Body-only, so it never collides with the
cookie-based `imperva` edge signature. Verified 2026-12-30.
"""

VENDOR = {'name': 'distil', 'deployment': 'cloud', 'addon': True, 'product_of': ['imperva'],
 'block': {'body_any': ['distilcaptchaform', 'distilcallbackguard',
                        'cdn.distilnetworks.com'], 'priority': 51}}
