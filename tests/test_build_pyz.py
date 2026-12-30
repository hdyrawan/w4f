"""The single-file zipapp build must produce a runnable w4f.pyz."""

import importlib.util
import pathlib
import subprocess
import sys

_p = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "build_pyz.py"
_spec = importlib.util.spec_from_file_location("w4f_build_pyz", _p)
build_pyz = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_pyz)


def test_pyz_builds_and_reports_version(tmp_path):
    pyz = build_pyz.build(tmp_path / "w4f.pyz")
    assert pyz.exists() and pyz.stat().st_size > 0
    out = subprocess.run([sys.executable, str(pyz), "--version"],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0 and "w4f" in out.stdout


def test_pyz_runs_without_optional_deps(tmp_path):
    # the zipapp bundles no C-extension deps; it must still import and run
    pyz = build_pyz.build(tmp_path / "w4f.pyz")
    out = subprocess.run([sys.executable, str(pyz), "--help"],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0 and "--target" in out.stdout
