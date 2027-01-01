"""The composite GitHub Action (action.yml) is the one-line CI entry point.

These tests lock in two properties that a manual edit could silently break:
its metadata shape, and — the one that matters for a security tool — that a
hostile ``target`` value is passed to w4f as DATA, never run as a shell command.
The Action binds every input to an env var and the scan script reads ``"$VAR"``;
a regression to inline ``${{ inputs.x }}`` interpolation would reintroduce shell
injection, and this test would catch it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTION = os.path.join(ROOT, "action.yml")


def _load():
    yaml = pytest.importorskip("yaml")
    with open(ACTION, encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_action_metadata_shape():
    d = _load()
    assert d["runs"]["using"] == "composite"
    # the inputs other repos/docs reference must stay stable
    for key in ("target", "target-json", "target-file", "fail-on",
                "sarif-file", "args", "soft-fail"):
        assert key in d["inputs"], f"missing input {key}"
    for key in ("sarif-file", "exit-code"):
        assert key in d["outputs"], f"missing output {key}"
    steps = d["runs"]["steps"]
    assert any(s.get("id") == "scan" for s in steps)


def test_no_action_expression_in_run_scripts():
    # No `${{ ... }}` may appear inside a run: body — for TWO reasons. (1) an
    # `${{ inputs.* }}` interpolation is a shell-injection vector. (2) GitHub
    # parses an action-expression inside a run body even in a shell COMMENT, so a
    # stray `${{ }}` (e.g. in a hardening note) makes the whole action fail to
    # load on the runner with "An expression was expected" — a YAML parser and a
    # bash-extraction test both miss it, only the real runner catches it. Inputs
    # are bound through env: and read as "$VAR"; keep run bodies expression-free.
    d = _load()
    for s in d["runs"]["steps"]:
        run = s.get("run", "")
        assert "${{" not in run, (
            f"step {s.get('name')!r} has a '${{{{' action-expression in its run "
            "body (even in a comment this breaks the action); bind values via "
            "env: and read \"$VAR\", and keep expressions out of run bodies")


def _scan_body(d) -> str:
    return [s for s in d["runs"]["steps"] if s.get("id") == "scan"][0]["run"]


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_scan_step_is_injection_safe_and_assembles_targets(tmp_path):
    d = _load()
    body = _scan_body(d)
    # a fake w4f that just echoes its argv, so we can inspect what it received
    fake = tmp_path / "w4f"
    fake.write_text("#!/usr/bin/env bash\nprintf 'ARG[%s]\\n' \"$@\"\nexit 0\n")
    fake.chmod(0o755)
    marker = tmp_path / "PWNED"
    env = dict(os.environ)
    env.update({
        "PATH": f"{tmp_path}:{env['PATH']}",
        "HOME": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "sum"),
        # one good host, one with surrounding whitespace, a blank line, and a
        # hostile value that WOULD run if the script interpolated it unsafely
        "W4F_TARGET": f"a.example.com\n  b.example.com:8443  \n\n`touch {marker}`\n",
        "W4F_TARGET_JSON": "", "W4F_TARGET_FILE": "",
        "W4F_FAIL_ON": "origin-exposed,cert-expired",
        "W4F_SARIF": "w4f.sarif", "W4F_JSON": "",
        "W4F_ARGS": "--timeout 12 --workers 40", "W4F_SOFT_FAIL": "false",
    })
    r = subprocess.run(["bash", "-c", body], env=env,
                       capture_output=True, text=True)
    out = r.stdout
    # the backtick value must NOT have executed
    assert not marker.exists(), "command injection: hostile target was executed"
    # it must instead be a literal --target argument
    assert f"ARG[`touch {marker}`]" in out
    # good hosts assembled, trimmed, blank line skipped
    assert "ARG[a.example.com]" in out
    assert "ARG[b.example.com:8443]" in out
    assert out.count("ARG[--target]") == 3
    # the gate and passthrough args came through
    assert "ARG[--fail-on]" in out and "ARG[origin-exposed,cert-expired]" in out
    assert "ARG[--sarif]" in out and "ARG[w4f.sarif]" in out
    assert "ARG[--workers]" in out and "ARG[40]" in out
    # outputs recorded for downstream steps
    written = (tmp_path / "out").read_text()
    assert "sarif-file=w4f.sarif" in written and "exit-code=0" in written


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_args_passthrough_is_injection_safe(tmp_path):
    # the `args` passthrough is word-split, but a backtick / $() / glob in it
    # must reach w4f as literal arguments, never run as a shell command
    d = _load()
    body = _scan_body(d)
    fake = tmp_path / "w4f"
    fake.write_text("#!/usr/bin/env bash\nprintf 'ARG[%s]\\n' \"$@\"\nexit 0\n")
    fake.chmod(0o755)
    marker = tmp_path / "ARGPWNED"
    env = dict(os.environ)
    env.update({
        "PATH": f"{tmp_path}:{env['PATH']}", "HOME": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "sum"),
        "W4F_TARGET": "a.example.com", "W4F_TARGET_JSON": "", "W4F_TARGET_FILE": "",
        "W4F_FAIL_ON": "", "W4F_SARIF": "w4f.sarif", "W4F_JSON": "",
        "W4F_ARGS": f"--timeout 5 `touch {marker}` $(touch {marker}) *",
        "W4F_SOFT_FAIL": "false",
    })
    r = subprocess.run(["bash", "-c", body], env=env, capture_output=True, text=True)
    assert not marker.exists(), "command injection via args"
    # '*' reached w4f literally (no glob expansion), and the backtick survived as
    # data (word-split into tokens by read -ra, but never evaluated)
    assert "ARG[*]" in r.stdout
    assert "`touch" in r.stdout and "$(touch" in r.stdout


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_a_header_belongs_in_a_file_not_in_args(tmp_path):
    """`args` is split on spaces, quotes or not, and printed in the job log. So a
    header given there is broken and public; --header @FILE is neither."""
    from w4f import cli
    fake = tmp_path / "w4f"
    fake.write_text("#!/usr/bin/env bash\nprintf 'ARG[%s]\\n' \"$@\"\n")
    fake.chmod(0o755)
    (tmp_path / "headers").write_text("X-Tester: hunter2 hunter3\n")

    def scan(args):
        env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "HOME": str(tmp_path),
               "GITHUB_OUTPUT": str(tmp_path / "out"), "GITHUB_STEP_SUMMARY": str(tmp_path / "sum"),
               "W4F_TARGET": "a.example.com", "W4F_TARGET_JSON": "", "W4F_TARGET_FILE": "",
               "W4F_FAIL_ON": "", "W4F_SARIF": "w4f.sarif", "W4F_JSON": "", "W4F_ARGS": args,
               "W4F_SOFT_FAIL": "false"}
        out = subprocess.run(["bash", "-c", _scan_body(_load())], env=env, capture_output=True,
                             text=True).stdout
        return out, [x[4:-1] for x in out.splitlines() if x.startswith("ARG[")]

    log, argv = scan("--header 'X-Tester: hunter2 hunter3'")
    assert argv[-4:] == ["--header", "'X-Tester:", "hunter2", "hunter3'"]
    assert "hunter2" in log
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 2

    log, argv = scan(f"--header @{tmp_path}/headers --quiet")
    assert argv[-3:] == ["--header", f"@{tmp_path}/headers", "--quiet"]
    assert "hunter" not in log
    assert cli.build_parser().parse_args(argv).header == [f"@{tmp_path}/headers"]


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_install_step_is_injection_safe(tmp_path):
    # version/extras feed the pip spec; a $(...) in either must be an inert pip
    # argument, not a command. Use a fake pipx that echoes its args and a stub
    # python3 so the install step runs without touching the network.
    d = _load()
    install = [s for s in d["runs"]["steps"]
               if "Install" in (s.get("name") or "")][0]["run"]
    marker = tmp_path / "INSTALLPWNED"
    (tmp_path / "pipx").write_text(
        "#!/usr/bin/env bash\nprintf 'PIPX[%s]\\n' \"$@\"\nexit 0\n")
    (tmp_path / "pipx").chmod(0o755)
    # a fake `w4f` so the post-install PATH check and `w4f --version` succeed
    (tmp_path / "w4f").write_text("#!/usr/bin/env bash\necho w4f 0.0.0\n")
    (tmp_path / "w4f").chmod(0o755)
    env = dict(os.environ)
    env.update({
        "PATH": f"{tmp_path}:{env['PATH']}", "HOME": str(tmp_path),
        "GITHUB_PATH": str(tmp_path / "gh_path"),
        "W4F_VERSION": f"; touch {marker}", "W4F_EXTRAS": f"$(touch {marker})",
    })
    r = subprocess.run(["bash", "-c", install], env=env, capture_output=True, text=True)
    assert not marker.exists(), "command injection via version/extras"
    # the hostile text survived as a single quoted pip spec argument
    assert f"$(touch {marker})" in r.stdout


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_scan_step_errors_with_no_target(tmp_path):
    d = _load()
    body = _scan_body(d)
    env = dict(os.environ)
    env.update({
        "HOME": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "sum"),
        "W4F_TARGET": "", "W4F_TARGET_JSON": "", "W4F_TARGET_FILE": "",
        "W4F_FAIL_ON": "", "W4F_SARIF": "w4f.sarif", "W4F_JSON": "",
        "W4F_ARGS": "", "W4F_SOFT_FAIL": "false",
    })
    r = subprocess.run(["bash", "-c", body], env=env,
                       capture_output=True, text=True)
    assert r.returncode == 2
    assert "no target given" in (r.stdout + r.stderr)


def test_soft_fail_lets_usage_error_through():
    """soft-fail must suppress finding codes (1/3/4) but NEVER a usage error
    (exit 2: a mistyped --fail-on or an unusable --baseline). Swallowing exit 2
    would let a misconfigured gate silently never run. Lifts the exact guard the
    action's scan step applies and checks it per code."""
    d = _load()
    scan = next(s for s in d["runs"]["steps"] if s.get("id") == "scan")
    assert 'code" != "2"' in scan["run"], "soft-fail no longer special-cases exit 2"
    guard = 'if [ "$SF" = "true" ] && [ "$code" != "2" ]; then exit 0; fi; exit $code'
    results = {}
    for code in range(5):
        p = subprocess.run(["bash", "-c", f'SF=true; code={code}; {guard}'])
        results[code] = p.returncode
    assert results == {0: 0, 1: 0, 2: 2, 3: 0, 4: 0}
