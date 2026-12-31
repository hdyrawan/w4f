"""The README states numbers that drift when the table or version changes:
the product count, the count of products with IP ranges, and the Action's
pinned version. Nothing guarded them, so each drifted silently (the vendor
count, the "24 products" range count, the `@v0.30.5` Action pin all went
stale in turn). These tests tie each claim back to its source of truth, so a
future change that moves the number without updating the prose fails CI.
"""

import pathlib
import re

from w4f import __version__
from w4f.vendors import VENDORS, vendor_nets

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
EXAMPLE_WORKFLOW = ROOT / ".github" / "workflows" / "w4f-example.yml"


def test_product_count_matches_table():
    m = re.search(r"signatures for (\d+) products", README)
    assert m, "README no longer states the product count in the expected phrasing"
    assert int(m.group(1)) == len(VENDORS), (
        f"README says {m.group(1)} products but the table has {len(VENDORS)}"
    )


def test_netblock_product_count_matches_table():
    m = re.search(r"IP ranges are included for (\d+) products", README)
    assert m, "README no longer states the IP-range product count as expected"
    with_nets = sum(1 for name in VENDORS if vendor_nets(name))
    assert int(m.group(1)) == with_nets, (
        f"README says IP ranges for {m.group(1)} products but {with_nets} have nets"
    )


def test_action_pin_matches_current_version():
    # Every copy-paste Action example (README and the runnable example workflow)
    # must pin the current release, not a stale one. Bump each in the same commit
    # as __version__ (the release flow does).
    sources = {"README.md": README, EXAMPLE_WORKFLOW.name: EXAMPLE_WORKFLOW.read_text()}
    seen_any = False
    for where, text in sources.items():
        pins = re.findall(r"hdyrawan/w4f@v([0-9]+\.[0-9]+\.[0-9]+)", text)
        for pin in pins:
            seen_any = True
            assert pin == __version__, (
                f"{where} pins the Action at v{pin} but __version__ is {__version__}"
            )
    assert seen_any, "no pinned Action version found to check"


def test_action_baked_pin_matches_current_version():
    # action.yml bakes W4F_PINNED so that pinning the action tag pins the tool
    # (empty `version` input installs ==__version__, not latest). It must track
    # __version__ or a tag-pinned run would silently install a different release.
    action = (ROOT / "action.yml").read_text()
    m = re.search(r'W4F_PINNED:\s*"==([0-9]+\.[0-9]+\.[0-9]+)"', action)
    assert m, "action.yml no longer bakes W4F_PINNED in the expected form"
    assert m.group(1) == __version__, (
        f"action.yml bakes w4f =={m.group(1)} but __version__ is {__version__}"
    )
