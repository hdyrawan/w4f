# Security policy

## Scope

w4f is a passive reconnaissance tool. Its own threat surface is small: it
parses hostile, attacker-controlled input (DNS answers, TLS certificates, HTTP
headers, cookies, block pages) from the hosts it scans. The security concerns
that matter here are:

- a crafted response that crashes the scanner, hangs it, or escapes into the
  terminal / an output file (header injection, CSV formula injection, control
  characters, SSRF via redirects);
- a signature or heuristic that produces a confident but wrong attribution.

## Reporting a vulnerability

Please report privately using **GitHub Security Advisories**
("Report a vulnerability" under the repository's Security tab) rather than a
public issue. Include a minimal reproduction — ideally the raw response or a
synthetic host that triggers it. No scanning of third parties is needed to
report.

You can expect an acknowledgement within a few days. There is no bounty.

## Using w4f safely

- The default scan is passive (DNS, one TLS handshake, one GET). `--verify`
  sends one attack-shaped request and must only be used against systems you are
  authorised to test.
- `--check-origin` contacts origin servers directly and must only be used against
  systems you are authorised to test.
  - **It sends** one ordinary GET to each origin you declare, and to at most 4
    suspect addresses per host found in the target's own DNS. Each request uses
    the target's own server name and `Host` header. It also sends one reference
    GET through the edge. To detect a proxy on your own side, it sends a TLS
    handshake without a request to `192.0.2.1` or `2001:db8::1`, addresses nobody
    owns, at most once for each host, origin port and IP version. There are no
    payloads, and redirects are not followed.
  - **It refuses to contact** internal addresses (private, loopback, link-local,
    cloud metadata) unless every address of the target is internal and you
    declared the origin. Internal addresses found in DNS are never contacted.
  - **Check your addresses first.** A stale DNS record or an old declaration can
    point at an address that now belongs to someone else.
  - **Its output is sensitive.** Origin addresses appear in the console and in
    every JSON, Markdown, HTML and SARIF report. Anyone who has one can try to go
    around your WAF. Pass origins with `--known-origins FILE`, written from a
    secret, rather than on the command line; use `--quiet` in CI; and don't commit
    the file or publish the reports. A SARIF upload to code scanning carries the
    addresses too.
- `--header` identifies you on authorised tests. Its value may be a secret:
  - **Use `--header @FILE` for a secret.** A value on the command line is visible to
    other users in the process list.
  - **It goes to the target**, even if its certificate is not valid. After a redirect
    it goes only to the `www.` form and to subdomains, and only if their certificate
    is valid. With `--check-origin` it goes to every address checked. An outdated
    address may belong to someone else, who would then receive it.
  - **w4f hides it in the output when a server repeats it**, also in the usual
    encodings. It misses a value under 3 characters, or one the server has changed.
    Check the output before sharing it.
  - **Never use the secret that your origin trusts.** A closed origin would answer
    and look open.
- Output can contain internal addresses, certificate details, and
  attacker-controlled strings. Review it before sharing.
