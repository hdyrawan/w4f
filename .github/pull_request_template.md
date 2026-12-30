## What this changes


## For a new or changed signature
- [ ] Strongest available signal (published range / CNAME / cert over a header)
- [ ] A test that matches **and** a test that must not (a look-alike)
- [ ] `python -m pytest` passes
- [ ] `python scripts/benchmark.py` still clean

## Checks
- [ ] No scan results, host lists, or real target names in the diff, tests, or
      commit messages
- [ ] No new hard dependency; no active probing added to the passive path
- [ ] Docs/CHANGELOG updated if behaviour changed
