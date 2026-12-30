# Output reference

The report goes to stdout. Progress and file paths go to stderr. Use `--quiet`
to turn off console output when writing files.

| Option | Format |
|---|---|
| `--json FILE` | everything collected for each host |
| `--csv FILE` | one row per host with the top match |
| `--md FILE` | summary table and a section per host |
| `--sarif FILE` | SARIF 2.1.0, for code scanning dashboards |

Files are sorted by host so that two runs can be compared with `diff`. Console
order is set by `--sort`: `risk` (default), `host` or `edge`.

## JSON

The file is an array with one object per host. `fingerprint_host()` returns the
same object. This example is shortened:

```json
{
  "host": "www.example.com",
  "hostport": "www.example.com:443",
  "port": 443,
  "resolved": {
    "cname": ["www.example.com.cdn.cloudflare.net"],
    "ips": ["104.18.0.10"],
    "ptr": []
  },
  "tls": {
    "tls_version": "TLSv1.3",
    "alpn": "h2",
    "mtls": false,
    "chain_verified": true,
    "cert": {"issuer_org": "Cloudflare, Inc.", "spki_sha256": "..."},
    "http": {
      "status": "HTTP/1.1 200 OK",
      "headers": {"server": "cloudflare"},
      "set-cookie-list": [],
      "redirects": [],
      "final_host": "www.example.com"
    }
  },
  "verdict": [
    {
      "vendor": "cloudflare",
      "confidence": 82,
      "categories": ["netblock", "cert", "cname", "headers"],
      "evidence": ["header server: cloudflare", "..."]
    }
  ],
  "attribution": {
    "state": "ATTRIBUTED",
    "vendor": "cloudflare",
    "score": 82,
    "confidence": "HIGH",
    "basis": ["netblock", "cert", "cname", "headers"],
    "role": "edge",
    "alternatives": [],
    "layers": [],
    "related": []
  },
  "error": null
}
```

- `verdict` lists every match, highest score first.
- `attribution` is the conclusion drawn from those matches. Most scripts should
  use this. See the [attribution model](attribution-model.md).
- `attribution.role` is `edge`, or `origin` when only a web server or host was
  recognised. Check it before treating `vendor` as a CDN or WAF.

These keys appear only when they apply, so read them with `.get()` in Python:

| Key | Present when |
|---|---|
| `error_class` | the host had an error |
| `block` | a block page was recognised. `source` is `passive`, or `verify` if `--verify` provoked it |
| `interception` | a TLS inspection device on the scanner's network answered |
| `evidence_split` | a redirect led to another host, so the DNS and HTTP evidence describe different hosts |

## Errors

`error` is a readable message and `error_class` is a stable value for scripts.
Evidence collected before the failure is kept, so a host that times out can still
be attributed from its DNS records.

| `error_class` | Meaning |
|---|---|
| `dns-nxdomain` | the name doesn't exist |
| `dns-noanswer` | the name exists but has no address |
| `dns-timeout`, `dns-nonameserver`, `dns-error` | the lookup failed |
| `conn-refused`, `tcp-timeout`, `network-unreachable`, `connect` | the connection failed |
| `tls-timeout`, `tls-handshake`, `cert`, `tls` | the TLS handshake failed |
| `http-timeout`, `http-protocol`, `upstream`, `http` | the request failed |
| `redirect` | redirect loop, too many redirects, or a redirect to an internal address |
| `other` | anything else |

A server that asks for a client certificate is reported as `mtls`, not as an
error.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | every host was scanned |
| 1 | at least one host had an error; results are still written |
| 2 | invalid options, no targets, or an unreadable target file |

## Examples

```bash
# host, state and product
jq -r '.[] | [.hostport, .attribution.state, .attribution.vendor // "-"] | @tsv' out.json

# hosts behind a given product
jq -r '.[] | select(.attribution.vendor == "cloudflare") | .hostport' out.json

# results based only on headers or cookies
jq -r '.[] | select(.attribution.state == "ATTRIBUTED")
  | select(.attribution.basis - ["headers", "cookies"] == []) | .hostport' out.json

# certificate public key hashes
jq -r '.[] | [.hostport, .tls.cert.spki_sha256 // "-"] | @tsv' out.json
```
