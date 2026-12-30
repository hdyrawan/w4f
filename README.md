# w4f

[![CI](https://github.com/hdyrawan/w4f/actions/workflows/ci.yml/badge.svg)](https://github.com/hdyrawan/w4f/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/w4f)](https://pypi.org/project/w4f/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/hdyrawan/w4f/blob/main/LICENSE)

w4f identifies the CDN, WAF or load balancer in front of a TLS host, and shows
the evidence for each answer.

By default it is passive: DNS lookups, a TLS handshake, and an ordinary GET. It
compares what comes back (IP ranges, certificate, CNAME, PTR, headers, cookies)
with signatures for 102 products. When the evidence is thin or contradictory it
reports `UNKNOWN` or `AMBIGUOUS` instead of picking a name.

```console
$ w4f --target-file hosts.txt
HOST                  EDGE           CONF  BASIS                TLS     CERT               HTTP  NOTES
www.example.com:443   cloudflare  HIGH 82  net+cert+cname+http  1.3 h2  Cloudflare 73d      200
shop.example.net:443  AMBIGUOUS    MED 42  cname+ptr+http       1.3 h2  Amazon 60d          200
edge.example.io:443   unknown           -  -                    1.3 h2  Let's Encrypt 40d   200
cdn.example.net:443   akamai       LOW 20  cname                -       -                     -  ERR connect failed: timed out
api.example.org:443   nginx         LOW 7  http                 1.3 h2  Let's Encrypt 30d   200

shop.example.net:443
  EDGE    AMBIGUOUS
    aws-cloudfront                MEDIUM 42
    cloudflare                    MEDIUM 37
  BASIS
    aws-cloudfront      cname + ptr + http
    cloudflare          net + http
```

(Sample data, trimmed. Hosts that need a closer look get a block below the table.)

## Install

Requires Python 3.10 or later.

```bash
pipx install "w4f[full]"
```

The `full` extra adds `cryptography` for certificate details and `dnspython` for
CNAME and PTR lookups. w4f runs without them, but those signals drive most of
the stronger results, so install them unless you can't.

## Usage

```bash
w4f --target api.example.com                 # one host; --target is repeatable
w4f --target api.example.com:8443            # another port
w4f --target-file hosts.txt                  # one host[:port] per line
subfinder -d example.com -silent | w4f       # or read hosts from stdin

w4f --target api.example.com -v              # full evidence for every host
w4f --target-file hosts.txt --quiet --json out.json
w4f --target-file hosts.txt --delay 0.5      # slow down for large lists
```

Results can also be written as CSV, Markdown or SARIF. `w4f --help` lists every
option, and the [output reference][output] covers the JSON fields, error classes
and exit codes.

From Python:

```python
from w4f import fingerprint_host

result = fingerprint_host("api.example.com")
att = result["attribution"]
print(att["state"], att["vendor"], att["score"], att["basis"])
# ATTRIBUTED cloudflare 82 ['netblock', 'cert', 'cname', 'headers']
```

Scan failures are returned in `result["error"]` rather than raised.

## Reading the results

Each kind of evidence counts once towards a score:

| Basis | Points | Evidence |
|---|---|---|
| `net` | 30 | IP address in a known vendor range |
| `cert` | 25 | certificate issuer or organisation |
| `cname` | 20 | DNS alias to a vendor domain |
| `ptr` | 15 | reverse DNS |
| `http` | 7 | response headers |
| `cookie` | 3 | cookies |

70 and above is `HIGH`, 30 to 69 is `MED`, anything lower is `LOW`. The score is
not a probability. Look at the basis first: a result based only on `http` or
`cookie` rests on text that the server can set to anything.

| State | Meaning |
|---|---|
| `ATTRIBUTED` | one product fits best |
| `AMBIGUOUS` | two or more products have similarly strong evidence |
| `UNKNOWN` | nothing matched, or only weak matches that can't be separated |
| `INTERCEPTED` | a TLS inspection device on your own network answered instead |
| `ERROR` | the host couldn't be probed and DNS gave no clue |

If the only match is a web server such as nginx, that server is what appears in
the `EDGE` column. It means no CDN or WAF was recognised, not that there isn't
one. The [attribution model][model] explains the rules in full.

## Active checks

Some WAFs, including FortiWeb, F5 ASM and AWS WAF, can look like an ordinary
server until they block something. `--verify` sends one more request, with a
`<script>` tag and `' OR '1'='1` in the query string, and checks the reply for a
known block page.

That request is meant to look like an attack. It will probably be logged and may
trigger alerts or get your address blocked, so only use `--verify` on systems you
are authorised to test.

`--ws PATH` and `--grpc` also send one extra request each, to test for WebSocket
and gRPC support. All three are off by default.

## Limitations

- An unrecognised edge is not proof that a host is unprotected. A passive scan
  can't rule out a WAF.
- Coverage is uneven. Large CDNs are matched on several kinds of evidence, while
  about half of the signatures use only one. IP ranges are included for seven
  products.
- Vendors change their headers and ranges. If a result looks wrong, compare it
  with the `-v` output and please open an issue.
- Certificates are read but not trusted, so expired and self-signed ones still
  give results. The reported SPKI hash is whatever the server presented, not
  proof of its identity.
- Output can include internal addresses and certificate details. Check it before
  sharing.

## Contributing

Bug reports about wrong or missing results are the most useful contribution.
Include the `-v` output with hostnames and addresses you don't want public
removed.

Each product is a small file in [`w4f/signatures/`][signatures]. To add one, copy
`_template.py` and include a test that matches and a test that must not. The
[signature guide][guide] has the details.

```bash
git clone https://github.com/hdyrawan/w4f.git && cd w4f
pip install -e ".[dev]"
python -m pytest
```

The tests run offline against a local TLS server.

## License

[MIT](https://github.com/hdyrawan/w4f/blob/main/LICENSE)

[output]: https://github.com/hdyrawan/w4f/blob/main/docs/output.md
[model]: https://github.com/hdyrawan/w4f/blob/main/docs/attribution-model.md
[guide]: https://github.com/hdyrawan/w4f/blob/main/docs/vendor-signatures.md
[signatures]: https://github.com/hdyrawan/w4f/tree/main/w4f/signatures
