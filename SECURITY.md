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
- Output can contain internal addresses, certificate details, and
  attacker-controlled strings. Review it before sharing.
