"""--list-signatures: the coverage-enumeration command.

Answers the first question a prospective adopter asks ("does it detect my
stack?") without reading source. These tests mirror test_readme_consistency's
drift discipline: the listing must stay complete and in step with the live
signature table, so a generated coverage doc built from it cannot silently rot.
"""

from __future__ import annotations

import json

from w4f.cli import format_signature_list, _signature_rows, main
from w4f.vendors import VENDORS


def test_lists_every_vendor_exactly_once():
    rows = _signature_rows()
    names = [r["name"] for r in rows]
    assert names == sorted(VENDORS)              # complete, sorted, no dupes
    assert len(names) == len(VENDORS)


def test_text_shows_every_vendor_and_a_true_count():
    out = format_signature_list("text")
    for name in VENDORS:
        assert name in out
    # the footer count is the real table size (guards against a silent drop)
    assert f"{len(VENDORS)} products" in out


def test_json_is_valid_and_complete():
    rows = json.loads(format_signature_list("json"))
    assert len(rows) == len(VENDORS)
    for r in rows:
        assert set(r) == {"name", "role", "deployment", "signals"}
        assert r["role"] in ("edge", "add-on", "origin")
        assert isinstance(r["signals"], list)


def test_role_matches_the_engine_classification():
    # the listing must not invent a role the matcher would disagree with
    from w4f.attribution import role_of, _is_addon
    for r in _signature_rows():
        m = {"vendor": r["name"], "deployment": r["deployment"],
             "addon": VENDORS[r["name"]].get("addon")}
        expected = "add-on" if _is_addon(m) else role_of(m)
        assert r["role"] == expected


def test_known_vendors_have_expected_shape():
    by = {r["name"]: r for r in _signature_rows()}
    # cloudflare is an edge carried by (at least) a netblock and a cert
    assert by["cloudflare"]["role"] == "edge"
    assert "net" in by["cloudflare"]["signals"]
    assert "cert" in by["cloudflare"]["signals"]


def test_every_vendor_carries_at_least_one_signal():
    # a vendor with no listed signal can match nothing — a listing of it would
    # be a lie, and a sign of a malformed rule. (block is verify-only but still
    # a signal.) This is a cheap table-integrity guard the enumeration gives us.
    for r in _signature_rows():
        assert r["signals"], f"{r['name']} lists no detection signal"


def test_cli_flag_exits_zero_without_scanning(capsys):
    # --list-signatures is an early exit: it must return 0 and need no target.
    assert main(["--list-signatures"]) == 0
    assert f"{len(VENDORS)} products" in capsys.readouterr().out
    assert main(["--list-signatures", "json"]) == 0
    assert json.loads(capsys.readouterr().out)


def _load_gen():
    import importlib.util
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "gen_coverage.py"
    spec = importlib.util.spec_from_file_location("gen_coverage", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_coverage_doc_is_fresh_and_complete():
    # docs/coverage.md is generated from the table; keep it from rotting. Strict
    # equality catches both a new vendor missing from the page and a removed one
    # left behind (the check_ranges discipline, offline).
    gen = _load_gen()
    assert gen.DOC.exists(), "docs/coverage.md missing — run scripts/gen_coverage.py"
    assert gen.DOC.read_text(encoding="utf-8") == gen.render(), \
        "docs/coverage.md is stale — run: python scripts/gen_coverage.py"
    # and it names every product (the indexable-coverage promise)
    text = gen.DOC.read_text(encoding="utf-8")
    for name in VENDORS:
        assert f"| {name} |" in text
