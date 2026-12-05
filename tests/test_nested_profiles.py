"""Regressions for recursive profile discovery, CLI routing and completion."""
import contextlib
import importlib.util
import io
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")
spec = importlib.util.spec_from_file_location("vpnroute_nested", ROOT / "cli.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class NestedProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        wg = self.root / "wireguard"
        proxy = self.root / "proxy"
        for path in (wg, proxy / "mullvad", proxy / "xeovo" / "europe", wg / "corporate"):
            path.mkdir(parents=True, exist_ok=True)
        (wg / "wrk.conf").write_text("dummy")
        (wg / "corporate" / "wrk.conf").write_text("dummy")
        (proxy / "mullvad" / "mullvad-uk.json").write_text("{}")
        (proxy / "mullvad" / "mullvad-de.json").write_text("{}")
        (proxy / "xeovo" / "europe" / "nl.json").write_text("{}")
        self.patched_env = mock.patch.dict(os.environ, {"VPN_ROUTE_PROFILE_DIR": str(self.root)})
        self.patched_env.start()
        self.addCleanup(self.patched_env.stop)

    def test_discovery_exposes_relative_profile_hierarchy(self):
        self.assertEqual(list(cli.profiles()), [
            "corporate/wrk", "mullvad/mullvad-de", "mullvad/mullvad-uk", "wrk", "xeovo/europe/nl"
        ])
        self.assertEqual(cli.profiles()["mullvad/mullvad-uk"][0], "proxy")
        self.assertTrue(cli.profiles()["corporate/wrk"][1].name.endswith("wrk.conf"))

    def test_discovery_ignores_unsafe_names_and_symlinked_entries(self):
        (self.root / "proxy" / "bad dir").mkdir()
        (self.root / "proxy" / "bad dir" / "no.json").write_text("{}")
        (self.root / "proxy" / "mullvad" / "bad name.json").write_text("{}")
        (self.root / "proxy" / "linked").symlink_to(self.root / "proxy" / "mullvad", target_is_directory=True)
        (self.root / "proxy" / "linked-profile.json").symlink_to(self.root / "proxy" / "mullvad" / "mullvad-uk.json")
        self.assertEqual(len(cli.profiles()), 5)

    def test_duplicate_names_only_conflict_if_same_relative_path(self):
        (self.root / "wireguard" / "mullvad").mkdir()
        (self.root / "wireguard" / "mullvad" / "mullvad-uk.conf").write_text("dummy")
        with self.assertRaisesRegex(ValueError, "Duplicate profile name: mullvad/mullvad-uk"):
            cli.profiles()

    def test_parse_nested_names_and_all_application_arguments(self):
        entries = cli.profiles()
        for cmd in [
            ["mullvad", "mullvad-uk", "--", "curl", "--help"],
            ["mullvad/mullvad-uk", "--", "curl", "--help"],
            ["mullvad", "mullvad-uk", "curl", "--help"],
        ]:
            name, app = cli.select_profile(cmd, entries)
            self.assertEqual(name, "mullvad/mullvad-uk")
            self.assertEqual(app[-2:], ["curl", "--help"])
        for cmd in [
            ["wrk", "--", "curl", "https://example.org/api"],
            ["wrk", "/bin/sh", "-c", "echo hi"],
            ["wrk", "bash", "-l"],
            ["wrk", "--", "git", "-C", "/tmp", "status"],
        ]:
            name, app = cli.select_profile(cmd, entries)
            self.assertEqual(name, "wrk")
            self.assertEqual(app, cmd[1:])

    def test_existing_flat_profile_coexists_with_same_named_group(self):
        (self.root / "proxy" / "mullvad.json").write_text("{}")
        entries = cli.profiles()
        self.assertEqual(cli.select_profile(["mullvad", "mullvad-uk", "firefox"], entries),
                         ("mullvad/mullvad-uk", ["firefox"]))
        self.assertEqual(cli.select_profile(["mullvad", "--", "mullvad-uk"], entries),
                         ("mullvad", ["--", "mullvad-uk"]))
        values = cli.completion_suggestions(["run", "mullvad"])
        self.assertIn(("word", "mullvad-uk", "sing-box"), values)
        self.assertTrue(any(kind == "program" for kind, _, _ in values))
        self.assertEqual(cli.completion_suggestions(["run", "mullvad", "mullvad-uk"])[0][0], "program")

    def test_nested_completion_and_dynamic_added_profiles(self):
        cases = {
            (): "mullvad",
            ("run",): "mullvad",
            ("run", "mullvad"): "mullvad-uk",
            ("run", "xeovo"): "europe",
            ("run", "xeovo", "europe"): "nl",
            ("stop", "mullvad"): "mullvad-uk",
        }
        for previous, expected in cases.items():
            with self.subTest(previous=previous):
                self.assertIn(expected, [value for _, value, _ in cli.completion_suggestions(list(previous))])
        for words in [
            ["run", "mullvad", "mullvad-uk"],
            ["run", "mullvad", "mullvad-uk", "--"],
            ["mullvad", "mullvad-uk"],
        ]:
            self.assertEqual(cli.completion_suggestions(words)[0][0], "program")
        self.assertEqual(cli.completion_suggestions(["run", "mullvad", "mullvad-uk", "curl"])[0][0], "argument")
        self.assertEqual(cli.completion_suggestions(["stop", "mullvad", "mullvad-uk"]), [])
        (self.root / "proxy" / "mullvad" / "mullvad-fr.json").write_text("{}")
        self.assertIn("mullvad-fr", [s[1] for s in cli.completion_suggestions(["run", "mullvad"])])

    def test_stop_and_session_keys_use_full_relative_path(self):
        self.assertNotEqual(cli.session_key("mullvad/mullvad-uk"), cli.session_key("xeovo/mullvad-uk"))
        self.assertNotEqual(cli.session_key("wrk"), cli.session_key("corporate/wrk"))
        with mock.patch.object(cli, "stop_shared", return_value=0) as stop:
            cli.main(["stop", "mullvad", "mullvad-uk"])
            stop.assert_called_once_with("mullvad/mullvad-uk")
        self.assertFalse(cli.nss_default("wireguard", None))
        self.assertTrue(cli.nss_default("composite", None))

    def test_run_passes_full_profile_to_shared_manager(self):
        class FakeConn:
            def recv(self, *args): raise BlockingIOError
            def close(self): pass
        with mock.patch.object(cli, "ensure_manager", return_value=(FakeConn(), {"namespace": "vo_test"})) as manager, \
             mock.patch.object(cli, "run_user_application", return_value=0) as application:
            cli.main(["run", "mullvad", "mullvad-uk", "--", "echo", "hello"])
            manager.assert_called_once()
            self.assertEqual(manager.call_args.args[0], "mullvad/mullvad-uk")
            application.assert_called_once_with("vo_test", ["echo", "hello"])

    def test_bash_completion_nested_and_program(self):
        bindir = self.root / "bin"
        bindir.mkdir()
        wrapper = bindir / "vpn-route"
        wrapper.write_text(f'#!{shutil.which("bash")}\nexec "{os.sys.executable}" "{ROOT / "cli.py"}" "$@"\n')
        wrapper.chmod(0o755)
        def complete(words):
            script = (f'source "{ROOT.parent / "completions/vpn-route.bash"}"\n'
                      f'COMP_WORDS=({" ".join(words)})\n'
                      'COMP_CWORD=$((${#COMP_WORDS[@]} - 1))\n'
                      '_vpn_route_complete\n'
                      'printf "%s\\n" "${COMPREPLY[@]}"\n')
            env = {**os.environ, "PATH": str(bindir) + ':' + os.environ.get("PATH", "")}
            return subprocess.run(["bash", "-c", script], check=True, text=True,
                                  capture_output=True, env=env).stdout.splitlines()
        self.assertIn("mullvad", complete(["vpn-route", "run", "mull"]))
        self.assertIn("mullvad-uk", complete(["vpn-route", "run", "mullvad", "mullv"]))
        self.assertIn("europe", complete(["vpn-route", "run", "xeovo", "eur"]))
        self.assertIn("nl", complete(["vpn-route", "run", "xeovo", "europe", "n"]))
        self.assertIn("python", complete(["vpn-route", "run", "mullvad", "mullvad-uk", "--", "py"]))
        self.assertIn("mullvad-uk", complete(["vpn-route", "stop", "mullvad", "mullv"]))

    def test_help_lists_grouped_examples(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            cli.main(["run", "--help"])
        self.assertIn("GROUP", output.getvalue())
        self.assertIn("provider", output.getvalue())


if __name__ == '__main__':
    unittest.main()
