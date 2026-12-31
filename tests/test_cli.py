"""CLI tests: argument parsing, --version, --target-json, error paths."""

from __future__ import annotations

import json
import sys

import pytest

from w4f.cli import _load_targets_from_json, _validate_hostport, build_parser


class TestTargetJson:
    def test_subdomainfinder_shape(self, tmp_path):
        # The exact shape exported by subdomain enumeration tools
        data = [
            {"subdomain": " cms.example.com", "ip": "1.2.3.4", "cloudflare": "false"},
            {"subdomain": " mbanking.example.com", "ip": "1.2.3.5", "cloudflare": "false"},
            {"subdomain": "cms.example.com", "ip": "1.2.3.4", "cloudflare": "false"},  # dup
        ]
        p = tmp_path / "subs.json"
        p.write_text(json.dumps(data))
        hosts = _load_targets_from_json(str(p))
        # leading-space trimmed, deduped case-insensitively, order kept
        assert hosts == ["cms.example.com", "mbanking.example.com"]

    def test_array_of_strings(self, tmp_path):
        p = tmp_path / "hosts.json"
        p.write_text(json.dumps(["a.example.com", " b.example.com", ""]))
        assert _load_targets_from_json(str(p)) == ["a.example.com", "b.example.com"]

    def test_dict_with_subdomains_key(self, tmp_path):
        p = tmp_path / "obj.json"
        p.write_text(json.dumps({"subdomains": ["x.example.com"]}))
        assert _load_targets_from_json(str(p)) == ["x.example.com"]

    def test_dict_with_hosts_key(self, tmp_path):
        p = tmp_path / "hosts-key.json"
        p.write_text(json.dumps({"hosts": ["a.example.com", "b.example.com"]}))
        assert _load_targets_from_json(str(p)) == ["a.example.com", "b.example.com"]

    def test_dict_with_targets_key(self, tmp_path):
        p = tmp_path / "targets-key.json"
        p.write_text(json.dumps({"targets": ["a.example.com"]}))
        assert _load_targets_from_json(str(p)) == ["a.example.com"]

    def test_dict_with_results_key(self, tmp_path):
        p = tmp_path / "results-key.json"
        p.write_text(json.dumps({"results": ["a.example.com"]}))
        assert _load_targets_from_json(str(p)) == ["a.example.com"]

    def test_dict_with_host_field_in_objects(self, tmp_path):
        # object entries may carry "host" or "name" instead of "subdomain"
        p = tmp_path / "host-field.json"
        p.write_text(json.dumps([{"host": "a.example.com"},
                                 {"name": "b.example.com"},
                                 {"subdomain": "c.example.com"}]))
        assert _load_targets_from_json(str(p)) == ["a.example.com", "b.example.com", "c.example.com"]

    def test_null_and_nonstring_subdomains_are_skipped(self, tmp_path):
        # a third-party enumeration export may carry a null or numeric subdomain;
        # it must be skipped, never coerced to a scanned host named "none"/"123".
        p = tmp_path / "nulls.json"
        p.write_text(json.dumps([{"subdomain": None, "ip": "1.2.3.4"},
                                 {"subdomain": 123},
                                 {"subdomain": "a.example.com"},
                                 42, None, "b.example.com"]))
        assert _load_targets_from_json(str(p)) == ["a.example.com", "b.example.com"]

    def test_nested_and_null_in_subdomains_list(self, tmp_path):
        p = tmp_path / "nested.json"
        p.write_text(json.dumps({"subdomains": ["ok.example.com", {"x": 1}, None, 99]}))
        assert _load_targets_from_json(str(p)) == ["ok.example.com"]

    def test_missing_file(self, tmp_path):
        import pytest
        with pytest.raises(FileNotFoundError):
            _load_targets_from_json(str(tmp_path / "nope.json"))

    def test_bad_json(self, tmp_path):
        import pytest
        p = tmp_path / "bad.json"
        p.write_text("not json")
        with pytest.raises(json.JSONDecodeError):
            _load_targets_from_json(str(p))

    def test_leading_bom_parses(self, tmp_path):
        # a BOM-prefixed (Windows-exported) JSON must parse, not error.
        p = tmp_path / "bom.json"
        p.write_bytes('\ufeff["a.example.com"]'.encode("utf-8"))
        assert _load_targets_from_json(str(p)) == ["a.example.com"]

    def test_deeply_nested_json_is_a_clean_error_not_a_traceback(self, tmp_path):
        # pathological nesting makes json raise RecursionError (a RuntimeError, not a
        # ValueError); main() must turn it into a clean usage error (exit 2).
        from w4f.cli import main
        p = tmp_path / "deep.json"
        p.write_text("[" * 60000 + "]" * 60000)
        assert main(["--target-json", str(p)]) == 2


class TestTargetFile:
    def test_comments_and_blanks_ignored(self, tmp_path):
        from w4f.cli import _load_targets_from_file
        p = tmp_path / "hosts.txt"
        p.write_text(
            "# sweep list\n"
            "a.example.com\n"
            "\n"
            "  b.example.com  \n"
            "   # indented comment\n"
            "c.example.com:8443\n"
        )
        assert _load_targets_from_file(str(p)) == [
            "a.example.com", "b.example.com", "c.example.com:8443"]

    def test_missing_file_raises(self, tmp_path):
        from w4f.cli import _load_targets_from_file
        import pytest
        with pytest.raises(FileNotFoundError):
            _load_targets_from_file(str(tmp_path / "nope.txt"))

    def test_leading_bom_does_not_corrupt_first_host(self, tmp_path):
        # a UTF-8 BOM is neither whitespace nor a control char, so without utf-8-sig
        # it glued to the first token and silently lost host #1.
        from w4f.cli import _load_targets_from_file
        p = tmp_path / "bom.txt"
        p.write_bytes("\ufeffa.example.com\nb.example.com\n".encode("utf-8"))
        assert _load_targets_from_file(str(p)) == ["a.example.com", "b.example.com"]


class TestTargetCsv:
    def test_header_with_host_column(self, tmp_path):
        from w4f.cli import _load_targets_from_csv
        p = tmp_path / "targets.csv"
        p.write_text("ip,host,cloudflare\n1.2.3.4,a.example.com,false\n1.2.3.5,b.example.com,false\n")
        assert _load_targets_from_csv(str(p)) == ["a.example.com", "b.example.com"]

    def test_header_with_subdomain_column(self, tmp_path):
        from w4f.cli import _load_targets_from_csv
        p = tmp_path / "subs.csv"
        p.write_text("subdomain,ip\nc.example.com,1.2.3.6\n")
        assert _load_targets_from_csv(str(p)) == ["c.example.com"]

    def test_bare_column_list_first_column(self, tmp_path):
        # no header row: every row's first column is the host
        from w4f.cli import _load_targets_from_csv
        p = tmp_path / "bare.csv"
        p.write_text("a.example.com\nb.example.com:443\n")
        assert _load_targets_from_csv(str(p)) == ["a.example.com", "b.example.com:443"]

    def test_empty_file(self, tmp_path):
        from w4f.cli import _load_targets_from_csv
        p = tmp_path / "empty.csv"
        p.write_text("")
        assert _load_targets_from_csv(str(p)) == []

    def test_leading_bom_header_detected(self, tmp_path):
        # a BOM must not glue to the header cell and break host-column detection.
        from w4f.cli import _load_targets_from_csv
        p = tmp_path / "bom.csv"
        p.write_bytes("\ufeffhost,ip\nx.example.com,1.2.3.4\n".encode("utf-8"))
        assert _load_targets_from_csv(str(p)) == ["x.example.com"]

    def test_malformed_csv_is_a_clean_error_not_a_traceback(self, tmp_path):
        # a NUL byte makes csv.reader raise csv.Error, which is neither OSError nor
        # ValueError; main() must turn it into a clean usage error (exit 2).
        from w4f.cli import main
        p = tmp_path / "nul.csv"
        p.write_bytes(b"host\na.example\x00com\n")
        assert main(["--target-csv", str(p)]) == 2


def _stub_probe(hostport, *a, **k):
    """Offline stand-in for probe_one: the suite must never touch the network."""
    host, _, port = hostport.rpartition(":")
    return {"host": host or hostport, "hostport": hostport, "port": 443,
            "resolved": {"ips": ["192.0.2.1"], "cname": [], "ptr": []},
            "ips": ["192.0.2.1"], "cname": [], "ptr": [], "tls": {},
            "verdict": [], "error": None}


class TestStdin:
    @pytest.fixture(autouse=True)
    def _offline(self, monkeypatch):
        monkeypatch.setattr("w4f.cli.probe_one", _stub_probe)

    def test_reads_hosts_when_not_tty(self, monkeypatch, capsys):
        from w4f.cli import main
        import io
        # fake pipe stdin: isatty() False + one host per line, comments ok
        monkeypatch.setattr(sys, "stdin", io.StringIO("# pipe\n8.8.8.8\n"))
        monkeypatch.setattr(sys, "argv", ["w4f", "--no-http", "--timeout", "2"])
        rc = main()
        out = capsys.readouterr().out
        assert rc in (0, 1)  # scanned or DNS-failed — either way it RAN
        assert "8.8.8.8" in out

    def test_pipe_hosts_are_validated_and_deduped(self, monkeypatch, capsys):
        from w4f.cli import main
        import io
        # duplicate + a junk line: dedup after validation, junk dropped
        monkeypatch.setattr(sys, "stdin", io.StringIO("8.8.8.8\n8.8.8.8\nfile:///etc/passwd\n"))
        monkeypatch.setattr(sys, "argv", ["w4f", "--no-http", "--timeout", "2"])
        rc = main()
        err = capsys.readouterr().err
        assert "dropping target 'file:///etc/passwd'" in err
        assert rc in (0, 1)

    def test_no_banner_skips_art_keeps_table(self, monkeypatch, capsys):
        from w4f.cli import main
        import io
        monkeypatch.setattr(sys, "stdin", io.StringIO("8.8.8.8\n"))
        monkeypatch.setattr(sys, "argv",
                            ["w4f", "--no-banner", "--no-http", "--timeout", "2"])
        rc = main()
        out = capsys.readouterr().out
        assert rc in (0, 1)
        assert "██" not in out                    # no figlet art
        assert "fingerprinting" not in out        # no tagline/version line
        assert out.lstrip().startswith("HOST")    # straight to the table


class TestParser:
    def test_version_flag(self):
        from w4f import __version__
        ap = build_parser()
        # argparse's version action raises SystemExit with the string on stdout
        import io
        import sys
        old = sys.stdout
        sys.stdout = buf = io.StringIO()
        try:
            with pytest_raises_systemexit():
                ap.parse_args(["--version"])
        finally:
            sys.stdout = old
        out = buf.getvalue()
        assert "w4f" in out
        assert __version__ in out

    def test_no_targets_error_path(self):
        ap = build_parser()
        ns = ap.parse_args([])
        assert ns.target is None
        assert ns.target_json is None

    def test_target_and_target_json_combine(self):
        ap = build_parser()
        ns = ap.parse_args(["--target", "a.com", "--target-json", "x.json"])
        assert ns.target == ["a.com"]
        assert ns.target_json == "x.json"

    def test_verify_flag_defaults_off(self):
        ap = build_parser()
        assert ap.parse_args(["--target", "a.com"]).verify is False
        assert ap.parse_args(["--target", "a.com", "--verify"]).verify is True

    def test_no_banner_flag(self):
        ap = build_parser()
        assert ap.parse_args(["--target", "a.com"]).no_banner is False
        assert ap.parse_args(["--target", "a.com", "--no-banner"]).no_banner is True

    def test_no_targets_exits_2(self, monkeypatch):
        from w4f.cli import main
        # A TTY stdin (no piped hosts) with no --target must exit 2.
        class Tty:
            def isatty(self):
                return True
        monkeypatch.setattr(sys, "stdin", Tty())
        assert main([]) == 2


class TestHostportValidation:
    """Security review: malicious --target-json input must be rejected."""

    def test_valid_hostname_ok(self):
        ok, msg = _validate_hostport("api.example.com")
        assert ok and msg == ""

    def test_valid_hostport_ok(self):
        ok, msg = _validate_hostport("api.example.com:8443")
        assert ok and msg == ""

    def test_invalid_port_rejected_not_silently_defaulted(self):
        # an out-of-range or non-numeric port is a typo; it must be dropped with
        # a message, never silently scanned on 443 (the old split_hostport
        # fallback). Covers >65535, non-digit, 0, negative, a bracketed-IPv6
        # out-of-range port, and exotic digit text that must not crash int()
        # (Unicode superscript, and a digit string past int()'s 4300-char limit).
        for bad in ("api.example.com:99999", "api.example.com:abc",
                    "api.example.com:0", "api.example.com:-1",
                    "[2001:db8::1]:99999", "[2001:db8::1]:abc",
                    "api.example.com:\u00b2", "api.example.com:" + "0" * 5000):
            ok, msg = _validate_hostport(bad)   # must return, never raise
            assert not ok and "port" in msg, bad[:30]

    def test_invalid_port_message_is_length_capped(self):
        # a hostile overlong port must not dump thousands of chars to stderr
        ok, msg = _validate_hostport("api.example.com:" + "0" * 5000)
        assert not ok and len(msg) < 60

    def test_valid_and_empty_port_and_ipv6_still_pass(self):
        # the port check must not break valid ports, a bare trailing colon
        # (default 443), or IPv6 literals (bracketed and bare multi-colon).
        for good in ("api.example.com:443", "api.example.com:8443",
                     "api.example.com:", "api.example.com",
                     "[2001:db8::1]:443", "[2001:db8::1]", "2001:db8::1", "::1"):
            ok, _ = _validate_hostport(good)
            assert ok, good

    def test_workers_default_is_fleet_scale(self):
        # concurrency must be on by default at fleet scale (not a timid 1-2);
        # thread creation is lazy so a high cap is free for a small sweep. This
        # locks the INTENT, not the exact number -- a future tune stays green.
        ns = build_parser().parse_args(["--target", "example.com"])
        assert ns.workers >= 16

    def test_empty_rejected(self):
        ok, msg = _validate_hostport("")
        assert not ok and "empty" in msg

    def test_control_character_rejected(self):
        ok, _ = _validate_hostport("api.example.com\nrm -rf /")
        assert not ok
        ok2, _ = _validate_hostport("api\x00example.com")
        assert not ok2

    def test_uri_scheme_rejected(self):
        ok, _ = _validate_hostport("file:///etc/passwd")
        assert not ok
        ok2, _ = _validate_hostport("http://api.example.com")
        assert not ok2

    def test_whitespace_in_hostname_rejected(self):
        ok, _ = _validate_hostport("api example.com")
        assert not ok

    def test_overlong_hostname_rejected(self):
        ok, _ = _validate_hostport("a" * 300 + ".example.com")
        assert not ok

    def test_private_ip_warned_not_dropped(self):
        # private/internal scanning is a legitimate use — warn, keep
        ok, msg = _validate_hostport("10.0.0.5")
        assert ok and "private" in msg
        ok2, _ = _validate_hostport("127.0.0.1")
        assert ok2
        ok3, msg3 = _validate_hostport("192.168.1.1")
        assert ok3 and "private" in msg3

    def test_public_ip_no_warning(self):
        ok, msg = _validate_hostport("8.8.8.8")
        assert ok and msg == ""


class TestFailOn:
    """--fail-on CI gating over already-collected findings."""

    def test_parse_valid_and_dedup(self):
        from w4f.cli import parse_fail_on
        assert parse_fail_on("origin-exposed, cert-weak") == ["origin-exposed", "cert-weak"]
        # whitespace, trailing comma, and a duplicate collapse
        assert parse_fail_on(" cert-weak , cert-weak ,") == ["cert-weak"]

    def test_parse_any_expands_to_all(self):
        from w4f.cli import parse_fail_on, _FAIL_ON_CHECKS
        assert parse_fail_on("any") == list(_FAIL_ON_CHECKS)

    def test_parse_unknown_raises(self):
        from w4f.cli import parse_fail_on
        with pytest.raises(ValueError):
            parse_fail_on("origin-exposed,bogus")

    def test_hits_counts_and_order(self):
        from w4f.cli import fail_on_hits, _FAIL_ON_CHECKS
        results = [
            {"exposure": {"exposure": "ORIGIN_EXPOSED"}},
            {"cert_health": "expired"},
            {"cert_weak": ["SHA-1 signature"]},
            {"attribution": {"state": "UNKNOWN"}},
            {"exposure": {"exposure": "PROTECTED"}, "cert_health": "ok"},  # clean
        ]
        hits = fail_on_hits(results, list(_FAIL_ON_CHECKS))
        assert hits == {"origin-exposed": 1, "cert-expired": 1,
                        "cert-weak": 1, "unknown-edge": 1}
        # order follows the requested checks, only matches reported
        assert list(fail_on_hits(results, ["cert-weak", "block", "origin-exposed"])) \
            == ["cert-weak", "origin-exposed"]

    def test_hits_empty_when_clean(self):
        from w4f.cli import fail_on_hits
        clean = [{"exposure": {"exposure": "PROTECTED"}, "cert_health": "ok"}]
        assert fail_on_hits(clean, ["origin-exposed", "cert-expired", "cert-weak"]) == {}

    def test_origin_exposed_catches_mixed_a_record_bypass(self):
        # A host PROTECTED on its edge IP but leaving a raw origin in the same
        # A-record (exposure.origin_candidates) is a direct CDN bypass; the
        # origin-exposed gate must fire on it even though the state is PROTECTED.
        from w4f.cli import fail_on_hits
        bypass = [{"exposure": {"exposure": "PROTECTED",
                                "origin_candidates": [{"ip": "203.0.113.9"}]}}]
        assert fail_on_hits(bypass, ["origin-exposed"]) == {"origin-exposed": 1}
        # a clean PROTECTED host with no origin candidate does NOT fire
        assert fail_on_hits([{"exposure": {"exposure": "PROTECTED"}}],
                            ["origin-exposed"]) == {}


class TestBaselineGate:
    """--baseline is a CI gate: an unusable baseline must fail closed (exit 2),
    never silently pass (regression that green-passed a missing/wrong-shape file)."""

    def _run(self, monkeypatch, extra):
        from w4f.cli import main
        monkeypatch.setattr(sys, "argv", ["w4f"])
        return main(["--target", "example.com", "--no-http", "--quiet"] + extra)

    def test_missing_baseline_exits_2(self, monkeypatch, tmp_path):
        with pytest.raises(SystemExit) as e:
            self._run(monkeypatch, ["--baseline", str(tmp_path / "nope.json")])
        assert e.value.code == 2

    def test_wrong_shape_baseline_exits_2(self, monkeypatch, tmp_path):
        p = tmp_path / "b.json"
        p.write_text('{"not": "a list"}')
        with pytest.raises(SystemExit) as e:
            self._run(monkeypatch, ["--baseline", str(p)])
        assert e.value.code == 2

    def test_invalid_json_baseline_exits_2(self, monkeypatch, tmp_path):
        p = tmp_path / "b.json"
        p.write_text("{bad json")
        with pytest.raises(SystemExit) as e:
            self._run(monkeypatch, ["--baseline", str(p)])
        assert e.value.code == 2

    def test_valid_list_baseline_is_accepted(self, monkeypatch, tmp_path):
        p = tmp_path / "b.json"
        p.write_text("[]")
        # an empty prior run is a usable baseline (no regressions) -> not exit 2
        rc = self._run(monkeypatch, ["--baseline", str(p)])
        assert rc in (0, 1, 3)  # whatever the scan yields, NOT a usage error

    def test_error_is_not_a_condition(self):
        # `error` is deliberately absent (a host error already forces exit 1)
        from w4f.cli import _FAIL_ON_CHECKS
        assert "error" not in _FAIL_ON_CHECKS

    def test_bogus_condition_exits_before_scanning(self):
        # an unknown condition must argparse-error (exit 2) without a network hop
        from w4f.cli import main
        with pytest.raises(SystemExit) as ei:
            main(["--target", "example.com", "--fail-on", "nope"])
        assert ei.value.code == 2

    def _stub(self, monkeypatch, **fields):
        """Monkeypatch probe_one to return one offline result with `fields`
        merged over a clean baseline (ATTRIBUTED, PROTECTED, no error)."""
        def stub(hostport, *a, **k):
            r = {"host": hostport, "hostport": hostport, "port": 443,
                 "resolved": {"ips": ["192.0.2.1"], "cname": [], "ptr": []},
                 "ips": ["192.0.2.1"], "cname": [], "ptr": [], "tls": {},
                 "verdict": [], "error": None,
                 "attribution": {"state": "ATTRIBUTED", "vendor": "x"},
                 "exposure": {"exposure": "PROTECTED"}}
            r.update(fields)
            return r
        monkeypatch.setattr("w4f.cli.probe_one", stub)

    def test_main_exits_4_on_match(self, monkeypatch, capsys):
        from w4f.cli import main
        monkeypatch.setattr("w4f.cli.HAVE_CRYPTO", True)
        self._stub(monkeypatch, cert_health="expired")
        rc = main(["--target", "h.example.com", "--no-http", "--quiet",
                   "--fail-on", "cert-expired"])
        assert rc == 4
        assert "fail-on: 1 cert-expired" in capsys.readouterr().err

    def test_main_exits_0_when_no_match(self, monkeypatch):
        from w4f.cli import main
        monkeypatch.setattr("w4f.cli.HAVE_CRYPTO", True)
        self._stub(monkeypatch, cert_health="ok")
        rc = main(["--target", "h.example.com", "--no-http", "--quiet",
                   "--fail-on", "cert-expired"])
        assert rc == 0

    def test_fail_on_takes_precedence_over_error_exit(self, monkeypatch):
        # a host that BOTH errored AND matches the gate -> exit 4 (the gate the
        # user asked for), not the generic errored-host exit 1
        from w4f.cli import main
        monkeypatch.setattr("w4f.cli.HAVE_CRYPTO", True)
        self._stub(monkeypatch, cert_health="expired", error="boom")
        rc = main(["--target", "h.example.com", "--no-http", "--quiet",
                   "--fail-on", "cert-expired"])
        assert rc == 4

    def test_outputs_written_before_gate_exits(self, monkeypatch, tmp_path):
        # the CI recipe uploads the SARIF AFTER --fail-on trips, so the file
        # must be written before the exit-4 gate. A refactor that moved the gate
        # earlier would hand CI an empty/missing artifact -- guard against it.
        import json
        from w4f.cli import main
        monkeypatch.setattr("w4f.cli.HAVE_CRYPTO", True)
        self._stub(monkeypatch, cert_health="expired")
        sarif = tmp_path / "w4f.sarif"
        rc = main(["--target", "h.example.com", "--no-http", "--quiet",
                   "--sarif", str(sarif), "--fail-on", "cert-expired"])
        assert rc == 4
        data = json.loads(sarif.read_text())
        assert any(x["ruleId"] == "w4f/cert-expired"
                   for x in data["runs"][0]["results"])

    def test_cert_gate_without_cryptography_fails_closed(self, monkeypatch):
        # a gate made ONLY of cert conditions is blind without cryptography (certs
        # aren't parsed), so it would silently pass -- fail closed (exit 2) instead
        from w4f.cli import main
        monkeypatch.setattr("w4f.cli.HAVE_CRYPTO", False)
        with pytest.raises(SystemExit) as ei:
            main(["--target", "h.example.com", "--fail-on", "cert-expired,cert-weak"])
        assert ei.value.code == 2

    def test_cert_gate_mixed_without_cryptography_warns_and_proceeds(self, monkeypatch, capsys):
        # a mixed gate keeps the evaluable conditions but warns about the blind ones
        from w4f.cli import main
        monkeypatch.setattr("w4f.cli.HAVE_CRYPTO", False)
        self._stub(monkeypatch)  # clean host: origin-exposed won't match -> rc 0
        rc = main(["--target", "h.example.com", "--no-http", "--quiet",
                   "--fail-on", "cert-weak,origin-exposed"])
        err = capsys.readouterr().err
        assert "cryptography" in err and "cert-weak" in err
        assert rc == 0

    def test_cert_gate_with_cryptography_no_warning(self, monkeypatch, capsys):
        from w4f.cli import main
        monkeypatch.setattr("w4f.cli.HAVE_CRYPTO", True)
        self._stub(monkeypatch)
        main(["--target", "h.example.com", "--no-http", "--quiet",
              "--fail-on", "cert-expired"])
        assert "cryptography" not in capsys.readouterr().err

    def test_empty_spec_errors_not_silent(self):
        # a spec that names no condition must error (exit 2), never silently
        # disable the gate and exit 0 — unsafe for a CI check
        from w4f.cli import main
        for spec in ("", " , ", ","):
            with pytest.raises(SystemExit) as ei:
                main(["--target", "h.example.com", "--fail-on", spec])
            assert ei.value.code == 2

    def test_unknown_token_errors_regardless_of_order(self):
        # `any` must not short-circuit validation of a later bad token
        from w4f.cli import main
        for spec in ("any,bogus", "bogus,any", "cert-weak,bogus"):
            with pytest.raises(SystemExit) as ei:
                main(["--target", "h.example.com", "--fail-on", spec])
            assert ei.value.code == 2


class TestThrottle:
    def test_base_delay_unchanged(self):
        from w4f.cli import Throttle
        t = Throttle(0.0)
        assert t.delay_for("example.com") == 0.0

    def test_bump_doubles_and_reset_restores(self):
        from w4f.cli import Throttle
        t = Throttle(0.5)
        assert t.delay_for("example.com") == 0.5
        t.bump("example.com")   # 1.0
        t.bump("example.com")   # 2.0
        assert t.delay_for("example.com") == 2.0
        t.reset("example.com")
        assert t.delay_for("example.com") == 0.5

    def test_bump_capped(self):
        from w4f.cli import Throttle
        t = Throttle(5.0)
        t.bump("x.com")  # 10
        t.bump("x.com")  # would be 20 -> capped at 10
        assert t.delay_for("x.com") == Throttle.CAP == 10.0

    def test_domains_isolated(self):
        from w4f.cli import Throttle
        t = Throttle(0.1)
        t.bump("busy.com")
        assert t.delay_for("busy.com") == 0.2
        assert t.delay_for("quiet.com") == 0.1

    def test_http_status_code_extraction(self):
        from w4f.cli import _http_status_code
        assert _http_status_code({"tls": {"http": {"status": "HTTP/1.1 429 Too Many Requests"}}}) == 429
        assert _http_status_code({"tls": {"http": {"status": "HTTP/2 200 OK"}}}) == 200
        assert _http_status_code({"tls": {"http": {"status": "ERROR: boom"}}}) is None


def pytest_raises_systemexit():
    import pytest
    return pytest.raises(SystemExit)


class TestPipelineInput:
    """stdin accepts bare hosts, URLs, and httpx/subfinder JSON lines."""

    def test_url_and_json_lines_parse_to_hosts(self):
        from w4f.cli import _read_host_lines
        lines = [
            "plain.example.com",
            "https://www.example.com/path",
            "https://api.example.com:8443/x",
            "http://legacy.example.com",
            '{"url":"https://cms.example.com","host":"cms.example.com"}',
            '{"input":"sub.example.com"}',
            "# comment",
            "",
        ]
        assert _read_host_lines(lines) == [
            "plain.example.com", "www.example.com", "api.example.com:8443",
            "legacy.example.com", "cms.example.com", "sub.example.com"]

    def test_default_https_port_is_dropped_but_other_ports_kept(self):
        from w4f.cli import _host_from_token
        assert _host_from_token("https://x.example.com:443/") == "x.example.com"
        assert _host_from_token("https://x.example.com:9443/") == "x.example.com:9443"

    def test_non_http_scheme_passes_through_to_validation(self):
        from w4f.cli import _host_from_token
        # not silently dropped here — the caller's validator rejects it loudly
        assert _host_from_token("file:///etc/passwd") == "file:///etc/passwd"

    def test_url_with_bad_port_does_not_crash(self):
        # urlsplit(...).port RAISES on an out-of-range/non-numeric port; a bad-port
        # URL in a --target-file or on stdin must not abort the whole run at parse
        # time. It passes through so target validation rejects it loudly.
        from w4f.cli import _host_from_token, _read_host_lines
        for bad in ("https://h.example.com:99999/x",
                    "http://h.example.com:abc",
                    "https://h.example.com:-1/y"):
            assert _host_from_token(bad) == bad          # no crash, passed through
        # a bad-port line does not take the whole list down with it
        out = _read_host_lines(["ok.example.com",
                                "https://h.example.com:99999/x",
                                "https://good.example.com:8443/"])
        assert "ok.example.com" in out
        assert "good.example.com:8443" in out


def test_http_status_code_parses_reason_phrase_less_throttle():
    # A rate-limiting edge may answer "HTTP/1.1 429" with no reason phrase; the
    # throttle backoff must still see 429/503 (the old " (\d{3}) " needed a
    # trailing space and silently returned None, so --delay never engaged).
    from w4f.cli import _http_status_code
    def r(status):
        return {"tls": {"http": {"status": status}}}
    assert _http_status_code(r("HTTP/1.1 429")) == 429
    assert _http_status_code(r("HTTP/2 503")) == 503
    assert _http_status_code(r("HTTP/1.1 200 OK")) == 200
    assert _http_status_code(r("")) is None
