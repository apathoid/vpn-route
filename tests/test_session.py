"""Hold-only guardian: no user application may execute through vopono's PTY."""
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

SCRIPT = (Path(__file__).resolve().parents[1] / "src") / 'session.sh'


class SessionTests(unittest.TestCase):
    def test_guardian_stays_alive_until_owner_closes_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / 'wireguard.conf'
            conf.write_text('stub')
            stop = root / 'stop.fifo'
            os.mkfifo(stop, 0o600)
            helper = root / 'helper'
            helper.write_text('#!' + shutil.which('bash') + '\nset -eu\n'
                              'touch "$(dirname "$2")/helper-ready"\n'
                              'cat >/dev/null\n'
                              'touch "$(dirname "$2")/helper-ended"\n')
            helper.chmod(0o700)
            sudo = root / 'fake-sudo'
            sudo.write_text('#!' + shutil.which('bash') + '\nset -eu\n[[ "$1" == -n ]] && shift\nexec "$@"\n')
            sudo.chmod(0o700)
            session = root / 'session-test.sh'
            session.write_text(SCRIPT.read_text().replace('/run/wrappers/bin/sudo', str(sudo)))
            proc = subprocess.Popen(['bash', str(session), 'wireguard', str(conf),
                                     '192.0.2.1', '443', 'udp', '', str(stop), str(os.getpid()), 'hold'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    env=dict(os.environ, VPN_ROUTE_PRIVILEGED_BIN=str(helper)))
            try:
                deadline = time.monotonic() + 7
                while not (root / 'session-ready').exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue((root / 'session-ready').exists())
                self.assertIsNone(proc.poll(), 'guardian must outlive tunnel readiness')
                fd = os.open(stop, os.O_WRONLY)
                os.write(fd, b'stop\n')
                os.close(fd)
                out, err = proc.communicate(timeout=7)
                self.assertEqual(proc.returncode, 0, (out, err))
                self.assertTrue((root / 'helper-ended').exists())
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == '__main__':
    unittest.main()
