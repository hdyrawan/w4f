"""Bypass detection (_ORIGIN_PTR) must stay in step with the origin-deployment
signatures. When a new hosting-provider origin is added, its real default reverse
DNS must ALSO be recognised by the exposure engine, or an A-record bypass through
that provider is silently missed (regression: Contabo/Scaleway/Leaseweb/choopa
were identified as origins but absent from _ORIGIN_PTR).
"""

import re

import pytest

from w4f.vendors import VENDORS
from w4f.exposure import _ptr_is_origin

# Representative real default PTRs for every origin-deployment vendor that has a
# PTR signal. Each MUST be recognised as an origin by the bypass detector.
ORIGIN_PTR_SAMPLES = {
    "aws-ec2":  ["ec2-1-2-3-4.compute-1.amazonaws.com", "ec2-1-2-3-4.eu-west-1.compute.amazonaws.com"],
    "ovh":      ["vps-0a1b2c3d.vps.ovh.net"],
    "hetzner":  ["static.4.3.2.1.clients.your-server.de"],
    "linode":   ["1-2-3-4.ip.linodeusercontent.com", "li1-2.members.linode.com"],
    "vultr":    ["1.2.3.4.vultrusercontent.com", "1.2.3.4.choopa.net"],
    "scaleway": ["1-2-3-4.pub.instances.scw.cloud"],
    "contabo":  ["vmi123456.contaboserver.net"],
    "leaseweb": ["hosted-by.leaseweb.com"],
    "google-cloud": ["1.2.3.4.bc.googleusercontent.com"],
}


@pytest.mark.parametrize("vendor,samples", ORIGIN_PTR_SAMPLES.items())
def test_origin_ptr_recognised(vendor, samples):
    for s in samples:
        assert _ptr_is_origin([s]), f"{vendor}: {s!r} not recognised as origin by _ORIGIN_PTR"


def test_every_origin_vendor_with_ptr_has_a_sample():
    """Guards the guard: if a future origin vendor with a PTR is added, this test
    forces a sample to be added here (which forces _ORIGIN_PTR coverage)."""
    have = set(ORIGIN_PTR_SAMPLES)
    need = {n for n, v in VENDORS.items()
            if v.get("deployment") == "origin" and v.get("ptr")}
    missing = need - have
    assert not missing, f"origin vendors with a ptr but no parity sample: {missing}"
