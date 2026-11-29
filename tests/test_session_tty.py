"""Namespace entry restores environment after privilege drop."""
import json
import pty
import select
import signal
import time
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ENVEXEC = (Path(__file__).resolve().parents[1] / "src") / 'envexec.py'


class EnvExecTests(unittest.TestCase):
    def test_envexec_preserves_stdin_and_stdout(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'environment.json'
            p.write_text(json.dumps({'PATH': os.environ['PATH'], 'MY_VAR': 'value', 'TERM': 'xterm-256color'}))
            p.chmod(0o600)
            r = subprocess.run([sys.executable, str(ENVEXEC), str(p), sys.executable,
                                '-c', 'import sys, os; print(os.environ["MY_VAR"]); print(sys.stdin.readline().strip())'],
                               input='input through original fd\n', text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(), ['value', 'input through original fd'])

    def test_original_controlling_terminal_is_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'environment.json'
            p.write_text(json.dumps({'PATH': os.environ['PATH'], 'TERM': 'xterm-256color'}))
            p.chmod(0o600)
            pid, fd = pty.fork()
            if pid == 0:
                code = ("import os, sys; "
                        "print('TTY_DIRECT=%s' % (os.isatty(0) and "
                        "os.tcgetpgrp(0) == os.getpgrp()), flush=True)")
                os.execve(sys.executable, [sys.executable, str(ENVEXEC), str(p),
                                            sys.executable, '-c', code], os.environ)
            output = b''
            try:
                deadline = time.monotonic() + 6
                while time.monotonic() < deadline:
                    if select.select([fd], [], [], 0.1)[0]:
                        try:
                            output += os.read(fd, 4096)
                        except OSError:
                            break
                        if b'TTY_DIRECT=True' in output:
                            break
                self.assertIn(b'TTY_DIRECT=True', output)
            finally:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
                os.close(fd)


if __name__ == '__main__':
    unittest.main()
