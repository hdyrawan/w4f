"""wordfence — waf vendor signature. See _template.py for the schema."""

VENDOR = {'name': 'wordfence',
 # 'wordfence' appears in the asset URLs (/wp-content/plugins/wordfence/…) of
 # every live WordPress site running Wordfence, not only its block page, so this
 # marker only indicates a block when the status is a refusal (trap #8).
 'block': {'body': ['wordfence'], 'priority': 51, 'needs_block_status': True},
 'deployment': 'on-prem'}
 # No `server` leg: Wordfence is a PHP WordPress plugin / auto_prepend_file
 # firewall running INSIDE the web server — it never sets the Server response
 # header (verified: no header('Server:…') anywhere in its source; its block
 # sets only 403 + Content-Type + Cache-Control + Retry-After). The former
 # `server: wf[_-]?waf` rule was phantom — `wf-waf` is only the internal library
 # directory path (vendor/wordfence/wf-waf/), never a header value, so it could
 # not fire. The block-body rule above is Wordfence's real passive artifact.
