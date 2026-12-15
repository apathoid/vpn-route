import contextlib
import errno
import fcntl
import json
import pty
import re
import select
import shlex
import signal
import struct
import termios
import time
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


    def test_explicit_target_shell_adapters(self):
        folder = self.root / "wireguard" / "provider" / "nested"
        folder.mkdir(parents=True)
        (folder / "fi.conf").write_text("dummy")
        (folder.parent / "de.conf").write_text("dummy")
        (self.root / "wireguard" / "provider.conf").write_text("dummy")
        bindir = self.root / "bin"
        bindir.mkdir()
        wrapper = bindir / "vpn-route"
        wrapper.write_text('#!' + shutil.which('bash') + '\nexec "' + os.sys.executable + '" "' + str(ROOT / 'cli.py') + '" "$@"\n')
        wrapper.chmod(0o755)
        env = dict(os.environ, PATH=str(bindir) + ':' + os.environ.get('PATH', ''))
        adapter = ROOT.parent / "completions"
        cases = [
            ("check --target ''", {"provider", "provider/de", "provider/nested", "provider/nested/fi", "wrk"}),
            ("check --target provider/", {"provider/de", "provider/nested", "provider/nested/fi"}),
            ("check --target=provider/", {"--target=provider/de", "--target=provider/nested", "--target=provider/nested/fi"}),
            ("check --target = provider/", {"provider/de", "provider/nested", "provider/nested/fi"}),
            ("check --group --target ''", {"provider", "provider/nested"}),
            ("check --target wrk --target provider/", {"provider/de", "provider/nested", "provider/nested/fi"}),
            ("check --target = wrk --target provider/", {"provider/de", "provider/nested", "provider/nested/fi"}),
            ("check --timeout 5 --target provider/", {"provider/de", "provider/nested", "provider/nested/fi"}),
        ]
        for words, expected in cases:
            with self.subTest(words=words):
                script = ('source "' + str(adapter / "vpn-route.bash") + '"\n'
                          'COMP_WORDS=(vpn-route ' + words + ')\n'
                          'COMP_CWORD=$((${#COMP_WORDS[@]}-1))\n'
                          '_vpn_route_complete\nprintf "%s\\n" "${COMPREPLY[@]}"\n')
                got = set(subprocess.check_output(["bash", "-c", script], env=env, text=True).splitlines())
                if words == "check --target ''":
                    self.assertTrue(expected <= got)
                else:
                    self.assertEqual(got, expected)

    @unittest.skipUnless(shutil.which("zsh"), "zsh is not installed")
    def test_explicit_target_zsh_adapter(self):
        # Exercise the actual adapter in Zsh, capturing _describe input at the
        # completion UI boundary. This is not an interactive ZLE/PTY test.
        folder = self.root / "wireguard" / "provider"
        folder.mkdir()
        (folder / "fi.conf").write_text("dummy")
        bindir = self.root / "bin"
        bindir.mkdir()
        wrapper = bindir / "vpn-route"
        wrapper.write_text('#!' + shutil.which('bash') + '\nexec "' + os.sys.executable + '" "' + str(ROOT / 'cli.py') + '" "$@"\n')
        wrapper.chmod(0o755)
        env = dict(os.environ, PATH=str(bindir) + ':' + os.environ.get('PATH', ''))
        adapter = ROOT.parent / "completions" / "_vpn-route"
        script = ('compdef() { :; }\n'
                  'compset() { [[ "$words[CURRENT]" == --target=* ]]; }\n'
                  '_describe() { printf "%s\\n" "${suggestions[@]}"; }\n'
                  'words=(vpn-route check --group --target=pro)\nCURRENT=4\n'
                  'source "' + str(adapter) + '"\n')
        result = subprocess.check_output(["zsh", "-f", "-c", script], env=env, text=True)
        self.assertIn("provider:Profile or group", result)
        self.assertNotIn("provider/fi:", result)


    def test_interactive_target_completion_bash_and_zsh(self):
        # Actual Readline/ZLE tab insertion, not synthetic COMP_WORDS or
        # _describe. Only __complete invokes the production CLI; Enter
        # prints the resolved argv, so the test cannot start a tunnel.
        folder = self.root / "wireguard/provider/nested"
        folder.mkdir(parents=True)
        (folder / "fi.conf").write_text("dummy")
        (folder.parent / "de.conf").write_text("dummy")
        (self.root / "wireguard/provider.conf").write_text("dummy")
        bindir = self.root / "bin"
        bindir.mkdir()
        wrapper = bindir / "vpn-route"
        python = shlex.quote(os.sys.executable)
        source = shlex.quote(str(ROOT / "cli.py"))
        report = shlex.quote('import json,sys; print("__C05_ARGV__"+json.dumps(sys.argv[1:]))')
        wrapper.write_text("#!" + shutil.which("bash") + "\n"
                           'if [[ "$1" == __complete ]]; then exec ' + python + " " + source + ' "$@"; fi\n'
                           "exec " + python + " -c " + report + ' "$@"\n')
        wrapper.chmod(0o755)
        env = dict(os.environ, PATH=str(bindir) + ":" + os.environ.get("PATH", ""),
                   TERM="xterm", HISTFILE="/dev/null", ZDOTDIR=str(self.root))
        adapter = ROOT.parent / "completions"
        cases = [
            ("check --target provider/nested/f", ["check", "--target", "provider/nested/fi"]),
            ("check --target=provider/d", ["check", "--target=provider/de"]),
            ("check --target=wrk --target provider/d", ["check", "--target=wrk", "--target", "provider/de"]),
            ("check --group --target provider/n", ["check", "--group", "--target", "provider/nested"]),
            ("check provider n", ["check", "provider", "nested"]),
            ("check --timeout 5 --target provider/d", ["check", "--timeout", "5", "--target", "provider/de"]),
            ("check --target wrk pr", ["check", "--target", "wrk", "pr"]),
        ]
        shells = [
            ("bash", ["--noprofile", "--norc", "-i"],
             "source " + shlex.quote(str(adapter / "vpn-route.bash"))),
        ]
        if shutil.which("zsh"):
            shells.append(("zsh", ["-f", "-i"],
                           "fpath=(" + shlex.quote(str(adapter)) + " $fpath); "
                           "autoload -Uz compinit; compinit -u -D; "
                           "autoload -Uz _vpn-route; compdef _vpn-route vpn-route"))
        for shell, flags, setup in shells:
            with self.subTest(shell=shell):
                pid, master = pty.fork()
                if pid == 0:
                    try:
                        os.execvpe(shell, [shell, *flags], env)
                    except OSError:
                        os._exit(127)
                def read_until(pattern, timeout=12):
                    data = bytearray()
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        if select.select([master], [], [], .1)[0]:
                            try:
                                data.extend(os.read(master, 65536))
                            except OSError as exc:
                                if exc.errno != errno.EIO:
                                    raise
                                break
                            match = re.search(pattern, data)
                            if match:
                                return match.groups()
                    self.fail("interactive completion missing result: " +
                              data[-3000:].decode(errors="replace"))
                try:
                    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))
                    os.write(master, (setup + "; printf '__C05_%s__\\n' READY\n").encode())
                    read_until(rb"__C05_READY__")
                    for command, expected in cases:
                        with self.subTest(command=command):
                            os.write(master, ("vpn-route " + command + "\t\n").encode())
                            (argv,) = read_until(rb"__C05_ARGV__(\[[^\r\n]*\])\r?\n")
                            self.assertEqual(json.loads(argv), expected)
                finally:
                    try:
                        os.write(master, b"exit\n")
                    except OSError:
                        pass
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline:
                        done, _ = os.waitpid(pid, os.WNOHANG)
                        if done:
                            break
                        time.sleep(.02)
                    else:
                        os.kill(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)
                    os.close(master)


if __name__ == '__main__':
    unittest.main()
