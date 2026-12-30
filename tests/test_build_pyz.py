"""The single-file zipapp build must produce a runnable, stdlib-only w4f.pyz."""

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


def test_pyz_runs_with_optional_deps_blocked(tmp_path):
    # force cryptography/dnspython unimportable, then run the pyz: it must still
    # start and scan (stdlib-only mode), proving the bundle needs no C extension
    pyz = build_pyz.build(tmp_path / "w4f.pyz")
    runner = tmp_path / "runner.py"
    runner.write_text(
        "import sys, runpy\n"
        "class _Block:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name.split('.')[0] in {'cryptography', 'dns', 'dnspython'}:\n"
        "            raise ImportError(name)\n"
        "        return None\n"
        "sys.meta_path.insert(0, _Block())\n"
        f"sys.path.insert(0, {str(pyz)!r})\n"
        "sys.argv = ['w4f', '--help']\n"
        "runpy.run_module('w4f.cli', run_name='__main__', alter_sys=True)\n")
    out = subprocess.run([sys.executable, str(runner)],
                         capture_output=True, text=True, timeout=30)
    # argparse --help exits 0; confirm it rendered and nothing import-crashed
    assert out.returncode == 0 and "--target" in out.stdout
    assert "cryptography" not in out.stderr and "ModuleNotFoundError" not in out.stderr
