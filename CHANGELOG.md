# Changelog

All notable changes to **w4f** — passive TLS / CDN / WAF / edge
fingerprinting. Versions are semver; a `v*` tag push triggers the
trusted-publisher release to PyPI (a version-bump commit alone does not
publish — see AGENTS.md).

## [0.1.44] — unreleased

Full-codebase review (features, quality, security). First release from the
fresh repository; earlier per-release notes are not carried over.

### Security
- Control characters stripped from every server-controlled string (headers,
  cookies, title, cert names) — blocks terminal escape / line-forging.
- `--csv` neutralises formula prefixes; `--md` escapes `|`, `<`, `>`, newlines.
- Redirects to private/loopback/link-local IP literals are refused unless the
  original target was internal; `http://` redirects no longer followed on TLS.
- CLI rejects `--workers < 1`, `--timeout <= 0`, and `--path`/`--ws` values
  containing whitespace/control characters (request-header injection).

### Fixed
- `requires` netblock specs never matched (`ip in list_of_networks`).
- Adaptive throttle now actually applies (pacing moved into the worker).
- IPv6 targets (`[v6]:port`, bare v6) parse; Host header carries non-443 port.
- False positives: `aws-waf` on any S3 response, `aws-s3` CNAME spanning
  separate CNAMEs, `cloudflare` on vanity CNAMEs, `pepyaka` on every Fastly
  CNAME (made Fastly hosts UNKNOWN), loose `shape`/`huawei` header rules.
- `--md` keeps DNS evidence on errored hosts and flags interception.
- Result gains `evidence_split` when the GET followed a redirect to another host.
- Packaging: `setuptools>=77` (SPDX license), `find_packages` in `setup.py`.
