#!/usr/bin/env python3
"""Build a single-file, dependency-free w4f.pyz you can run with any Python 3.10+.

    python scripts/build_pyz.py            # -> dist/w4f.pyz
    python3 dist/w4f.pyz --target example.com

The zipapp bundles only the pure-Python `w4f` package. The optional accelerators
(`cryptography`, `dnspython`) are NOT bundled — they are C/non-pure and not
portable in a zipapp — so a .pyz runs in stdlib-only mode (no certificate
parsing, no CNAME/PTR lookups). For the full signal set, `pipx install w4f[full]`.
If the two optional packages happen to be importable from the host environment,
w4f will still use them.
"""
from __future__ import annotations

import pathlib
import shutil
import tempfile
import zipapp

ROOT = pathlib.Path(__file__).resolve().parent.parent


def build(out: pathlib.Path) -> pathlib.Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        stage = pathlib.Path(td) / "app"
        stage.mkdir()
        # copy the package, excluding caches and compiled files
        shutil.copytree(ROOT / "w4f", stage / "w4f",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (stage / "__main__.py").write_text("from w4f.cli import main\nraise SystemExit(main())\n")
        zipapp.create_archive(stage, target=out, interpreter="/usr/bin/env python3")
    return out


if __name__ == "__main__":
    import sys
    target = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "w4f.pyz"
    p = build(target)
    print(f"built {p} ({p.stat().st_size // 1024} KiB)")
