# Contributing to w4f

Thanks for helping. The most useful contributions are **wrong or missing
results** — a host that is mislabelled, unrecognised, or flagged as exposed
when it isn't.

## Reporting a wrong or missing result

Open an issue with the `-v` (verbose) output for the host. Remove any hostname
or address you don't want public first; the evidence lines are what matter.
Say what you expected and why (a CNAME, a published range, a vendor doc).

## Adding or fixing a signature

Each product is one small file under [`w4f/signatures/`](w4f/signatures/).

1. Copy `w4f/signatures/_template.py` into the right family folder
   (`cdn/`, `waf/`, `bot/`, `gateways/`, `origins/`, `platforms/`).
2. Use the most specific, least spoofable signal you can: a published IP range
   or a vendor CNAME beats a `Server` header. Prefer evidence that a random
   origin cannot fake.
3. Add **a test that matches and a test that must not** (a look-alike). This is
   required — see the existing `tests/test_*_signatures.py` for the pattern.
4. Run the suite and the benchmark:

   ```bash
   pip install -e ".[dev]"
   python -m pytest
   python scripts/benchmark.py
   ```

If you change `--check-origin`, also run it against real web servers. This needs
Docker, takes under a minute once the images are pulled, and removes what it
created:

```bash
python3 scripts/origin_lab/lab.py run
```

The same goes for `--verify` and real WAFs:

```bash
python3 scripts/waf_lab/lab.py run
```

The [signature guide](docs/vendor-signatures.md) explains the schema, the
confidence weights, and the detection methodology in full.

## Principles this project will not bend on

- **Passive by default.** No attack payloads or active WAF-triggering in the
  default path. `--verify` is the only check that sends an attack-shaped request.
  It and the other active checks (`--check-origin`, `--ws`, `--grpc`) are opt-in,
  and may not be weakened.
- **No third-party enrichment.** Everything works offline against the target —
  no Shodan/ipinfo/whois lookups baked into the tool.
- **No hard dependencies.** `cryptography` and `dnspython` are optional; the
  tool degrades gracefully without them.
- **Calibrated over confident.** A correct `UNKNOWN` beats a wrong guess. A new
  signature is a claim about attribution, backed by evidence, not a note that a
  string was once seen.
- **Code only.** No scan results, host lists, or real target names in the repo,
  tests, commits, or releases.

By contributing you agree your work is licensed under the project's MIT license.
