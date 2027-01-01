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
    sources = {"README.md": README, EXAMPLE_WORKFLOW.name: EXAMPLE_WORKFLOW.read_text(),
               "docs/recipes.md": (ROOT / "docs" / "recipes.md").read_text()}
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


def test_readme_python_api_example_is_valid():
    # The README's headline Python snippet is the primary adoption surface for
    # library users; a rename of the public helper or an attribution key would
    # silently break it (the counts/pins tests above do not cover it). Tie the
    # documented call and dict keys to the real API so such a drift fails CI.
    import w4f
    assert hasattr(w4f, "fingerprint_host"), (
        "README imports `from w4f import fingerprint_host` but it is no longer exported"
    )
    # the snippet reads att["state"], att["vendor"], att["score"], att["basis"]
    documented = set(re.findall(r'att\["(\w+)"\]', README))
    assert {"state", "vendor", "score", "basis"} <= documented, (
        f"README's Python snippet no longer shows the documented attribution keys "
        f"(found {sorted(documented)})"
    )
    # every key the README accesses must exist in a real attribution result
    from w4f.attribution import attribute
    from w4f.scanner import fingerprint
    r = {"host": "x", "hostport": "x:443", "ips": ["104.18.0.10"],  # a cloudflare edge IP
         "cname": [], "ptr": [],
         "tls": {"http": {"status": "HTTP/1.1 200 OK", "headers": {}, "set-cookie-list": []}}}
    r["verdict"] = fingerprint(r)
    att = attribute(r)
    for key in documented:
        assert key in att, f"README reads att[{key!r}] but attribute() does not return it"
    assert att["state"] == "ATTRIBUTED" and att["vendor"] == "cloudflare"
