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
spec = importlib.util.spec_from_file_location("vpnroute_completion", ROOT / "cli.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class CompletionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "wireguard").mkdir()
        (self.root / "proxy").mkdir()
        (self.root / "wireguard" / "wrk.conf").write_text("dummy")
        (self.root / "proxy" / "xeovo-de.json").write_text("{}")
        self.env = mock.patch.dict(os.environ, {"VPN_ROUTE_PROFILE_DIR": str(self.root)})
        self.env.start()
        self.addCleanup(self.env.stop)

    def suggestions(self, *words):
        return cli.completion_suggestions(list(words))

    def test_global_help_and_each_command_help(self):
        for words in [[], ["-h"], ["--help"], ["help"], ["help", "run"],
                      ["run", "--help"], ["run", "--isolated", "-h"],
                      ["list", "--help"], ["status", "--help"],
                      ["stop", "--help"], ["gc", "--help"]]:
            with self.subTest(words=words), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(cli.main(words), 0)
                self.assertIn("usage: vpn-route", output.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as output:
            cli.main(["run", "--help"])
        text = output.getvalue()
        for option in cli.RUN_OPTIONS:
            self.assertIn(option, text)
        for command in cli.COMMANDS:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                cli.main([])
            self.assertIn(command, output.getvalue())

    def test_dynamic_profiles_and_commands(self):
        root = self.suggestions()
        for command in cli.COMMANDS:
            self.assertIn(command, [entry[1] for entry in root])
        for name in ("wrk", "xeovo-de"):
            self.assertIn(name, [entry[1] for entry in self.suggestions("run")])
            self.assertIn(name, [entry[1] for entry in self.suggestions("stop")])
        (self.root / "proxy" / "new-srv.json").write_text("{}")
        self.assertIn("new-srv", [entry[1] for entry in self.suggestions("run")])
        (self.root / "proxy" / "new-srv.json").unlink()
        self.assertNotIn("new-srv", [entry[1] for entry in self.suggestions("run")])

    def test_program_position_and_application_arguments(self):
        for words in [("run", "wrk"), ("run", "wrk", "--"),
                      ("run", "--isolated", "wrk", "--"), ("wrk", "--")]:
            self.assertEqual(self.suggestions(*words)[0][0], "program")
        for words in [("run", "wrk", "curl"),
                      ("run", "wrk", "--", "curl"),
                      ("run", "wrk", "--", "curl", "--help")]:
            self.assertEqual(self.suggestions(*words)[0][0], "argument")
        # `curl --help` belongs to curl, never to vpn-route.
        with mock.patch.object(cli, "run", return_value=0) as run:
            cli.main(["run", "wrk", "--", "curl", "--help"])
            run.assert_called_once_with(["wrk", "--", "curl", "--help"])

    def test_completion_command_has_no_network_or_root_side_effects(self):
        with mock.patch.object(cli, "resolve_ipv4", side_effect=AssertionError("DNS called")), \
             mock.patch.object(cli.subprocess, "call", side_effect=AssertionError("sudo called")), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(["__complete", "run"]), 0)
        self.assertIn("word\twrk\tWireGuard", output.getvalue())

    def test_bash_completion_profile_and_program(self):
        bindir = self.root / "bin"
        bindir.mkdir()
        wrapper = bindir / "vpn-route"
        wrapper.write_text('#!' + shutil.which('bash') + '\nexec "' + os.sys.executable + '" "' + str(ROOT / 'cli.py') + '" "$@"\n')
        wrapper.chmod(0o755)
        def execute(line):
            script = (
                'source "' + str(ROOT.parent / 'completions/vpn-route.bash') + '"\n'
                'COMP_WORDS=(' + line + ')\n'
                'COMP_CWORD=$((${#COMP_WORDS[@]} - 1))\n'
                '_vpn_route_complete\n'
                'printf "%s\\n" "${COMPREPLY[@]}"\n'
            )
            env = dict(os.environ, PATH=str(bindir) + ':' + os.environ.get('PATH', ''))
            result = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, check=True)
            return result.stdout.splitlines()
        self.assertIn('run', execute('vpn-route ru'))
        self.assertIn('wrk', execute('vpn-route run wr'))
        self.assertIn('xeovo-de', execute('vpn-route run --isolated xe'))
        self.assertIn('python', execute('vpn-route run wrk -- py'))
        self.assertIn('--isolated', execute('vpn-route run --is'))
        self.assertIn('-i', execute('vpn-route run -i'))
        self.assertIn('xeovo-de', execute('vpn-route run -i xe'))
        self.assertIn('xeovo-de', execute('vpn-route -i xe'))
        self.assertIn('tsv', execute('vpn-route list -o t'))
        self.assertIn('never', execute('vpn-route list -c n'))
        self.assertNotIn('--passed', execute('vpn-route list -P --pa'))


if __name__ == '__main__':
    unittest.main()
