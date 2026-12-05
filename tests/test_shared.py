"""Shared-manager lifecycle and multi-application attachment tests."""
import contextlib
import importlib.util
import os
import io
import socket
import subprocess
import sys
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    'vpnroute_shared', (Path(__file__).resolve().parents[1] / "src") / 'cli.py'
)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SharedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'profiles' / 'wireguard').mkdir(parents=True)
        (self.root / 'profiles' / 'wireguard' / 'wrk.conf').write_text('stub config')
        (self.root / 'runtime').mkdir()
        self.env_patch = mock.patch.dict(os.environ, {
            'VPN_ROUTE_PROFILE_DIR': str(self.root / 'profiles'),
            'XDG_RUNTIME_DIR': str(self.root / 'runtime'),
            'VPN_ROUTE_SHARED_IDLE_SECONDS': '0.45',
        })
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def start_manager(self, guardian_metadata=None):
        digest = m.profile_digest(self.root / 'profiles' / 'wireguard' / 'wrk.conf')
        entered = threading.Event()
        exited = threading.Event()

        @contextlib.contextmanager
        def fake_tunnel(name, kind, src, owner_pid):
            self.assertEqual((name, kind), ('wrk', 'wireguard'))
            entered.set()
            try:
                yield dict(namespace='vo_vr123abc-u' + str(os.getuid()),
                           profile=name, kind=kind, ip='192.0.2.1', port=443, network='udp',
                           **(guardian_metadata or {}))
            finally:
                exited.set()

        error = []
        def runner():
            try:
                with mock.patch.object(m, 'tunnel_session', fake_tunnel):
                    m.manager_main('wrk', digest)
            except BaseException as exc:
                error.append(exc)

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        self.assertTrue(entered.wait(2))
        path, _, _ = m.session_paths('wrk')
        deadline = time.monotonic() + 2
        # A bound Unix socket path may appear before listen() is active.
        # Wait for the real manager greeting, not merely filesystem presence.
        greeting_received = False
        while time.monotonic() < deadline:
            if path.exists():
                try:
                    probe, _ = m.connect_manager(path, timeout=0.1)
                    probe.close()
                    greeting_received = True
                    break
                except (ConnectionError, OSError):
                    pass
            time.sleep(0.01)
        self.assertTrue(greeting_received, 'shared manager never accepted connections')
        return thread, exited, error

    def test_guardian_exit_closes_active_manager_and_allows_restart(self):
        marker = self.root / "session-ready"
        marker.touch()
        guardian = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            metadata = dict(guardian_pid=guardian.pid,
                            guardian_start_ticks=m.process_identity(guardian.pid),
                            guardian_ready=str(marker))
            thread, exited, errors = self.start_manager(metadata)
            path, _, _ = m.session_paths("wrk")
            with m.connect_manager(path)[0] as attached:
                guardian.terminate()
                guardian.wait(timeout=3)
                # Race a new attachment against the existing selector loop.
                with self.assertRaises((ValueError, OSError, ConnectionError)):
                    m.connect_manager(path,timeout=2)
                thread.join(3)
                self.assertFalse(thread.is_alive())
                self.assertTrue(exited.is_set())
                self.assertFalse(path.exists())
                self.assertEqual(len(errors),1)
                self.assertIn("guardian exited unexpectedly",str(errors[0]))
                self.assertEqual(attached.recv(1),b"")
                with mock.patch.object(m,"namespace_exists",return_value=True):
                    self.assertEqual(m.shared_status(),[])
            # Same profile/key can start a distinct fresh runtime.
            thread, exited, errors = self.start_manager()
            with m.connect_manager(path)[0]:
                pass
            m.stop_shared("wrk")
            thread.join(3)
            self.assertTrue(exited.is_set())
            self.assertEqual(errors,[])
        finally:
            if guardian.poll() is None:
                guardian.kill()
                guardian.wait()

    def test_helper_revocation_closes_admission_before_guardian_exit(self):
        marker = self.root/"session-ready"
        helper = self.root/"helper-ready"
        marker.touch(); helper.touch()
        guardian = subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"])
        try:
            meta = dict(guardian_pid=guardian.pid,guardian_start_ticks=m.process_identity(guardian.pid),
                        guardian_ready=str(marker),guardian_helper_ready=str(helper))
            thread, exited, errors = self.start_manager(meta)
            path, _, _ = m.session_paths("wrk")
            with m.connect_manager(path)[0] as app:
                helper.unlink()
                with self.assertRaises((ValueError,OSError,ConnectionError)):
                    m.connect_manager(path)
                thread.join(3)
                self.assertTrue(exited.is_set())
                self.assertEqual(len(errors),1)
                self.assertTrue(marker.exists())
                self.assertIsNone(guardian.poll())
                self.assertEqual(app.recv(1),b"")
                self.assertEqual(m.shared_status(),[])
        finally:
            guardian.terminate()
            guardian.wait(timeout=3)

    def test_startup_deadline_cancels_owned_process_and_holds_lock(self):
        source = self.root/"profiles"/"wireguard"/"wrk.conf"
        path, lock, _ = m.session_paths("wrk")
        driver = self.root/"manager.py"
        began = self.root/"began"
        cleaned = self.root/"cleaned"
        # Run the actual detached manager entrypoint and signal handler.
        # The synthetic tunnel blocks before readiness and verifies the parent
        # still holds the per-profile startup lock throughout unwinding.
        driver.write_text("import sys, importlib.util, contextlib, time, fcntl\n"
            "from pathlib import Path\n"
            f"spec=importlib.util.spec_from_file_location('fixture_cli',{str(Path(m.__file__).resolve())!r})\n"
            "m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "@contextlib.contextmanager\n"
            "def tunnel(*args):\n"
            f"    Path({str(began)!r}).touch()\n"
            "    try:\n"
            "        while True: time.sleep(.02)\n"
            "        yield {}\n"
            "    finally:\n"
            f"        with open({str(lock)!r},'a+b') as lock:\n"
            "            try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)\n"
            f"            except BlockingIOError: Path({str(cleaned)!r}).touch()\n"
            "            else: raise AssertionError('startup lock released before cleanup')\n"
            "m.tunnel_session=tunnel\n"
            "sys.exit(m.main())\n")
        with mock.patch.object(m,"__file__",str(driver)), \
             mock.patch.object(m,"SHARED_STARTUP_SECONDS",0.9), \
             self.assertRaisesRegex(ValueError,"failed to start"):
            m.ensure_manager("wrk","wireguard",source)
        self.assertTrue(began.exists())
        self.assertTrue(cleaned.exists())
        self.assertFalse(path.exists())
        # A subsequent independently started manager can serve the same key.
        thread, exited, errors = self.start_manager()
        with m.connect_manager(path)[0]:
            pass
        m.stop_shared("wrk")
        thread.join(3)
        self.assertTrue(exited.is_set())
        self.assertEqual(errors,[])

    def test_shared_runtime_disconnect_preserves_foreground_exit(self):
        for disconnected in (False,True):
            with self.subTest(disconnected=disconnected):
                client, server = socket.socketpair()
                def app(namespace, argv):
                    if disconnected:
                        server.close()
                    return 42
                try:
                    with mock.patch.object(m,"ensure_manager",return_value=(client,{"namespace":"fixture"})), \
                         mock.patch.object(m,"run_user_application",side_effect=app), \
                         contextlib.redirect_stderr(io.StringIO()) as err:
                        self.assertEqual(m.run(["wrk","--","zsh"]),42)
                    self.assertEqual("shared runtime disconnected" in err.getvalue(),disconnected)
                finally:
                    server.close()
                    client.close()

    def test_two_independent_clients_share_same_namespace(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        c1, first = m.connect_manager(path)
        c2, second = m.connect_manager(path)
        self.assertEqual(first['namespace'], second['namespace'])
        c1.close()
        time.sleep(0.12)
        self.assertTrue(thread.is_alive(), 'closing the browser must not disconnect dev server')
        c2.close()
        thread.join(3)
        self.assertFalse(thread.is_alive(), 'last client release should eventually clean up')
        self.assertTrue(exited.is_set())
        self.assertFalse(path.exists())
        self.assertEqual(errors, [])

    def test_stop_refuses_to_break_another_application(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        with m.connect_manager(path)[0] as browser:
            with self.assertRaisesRegex(ValueError, 'Other applications'):
                m.stop_shared('wrk')
            self.assertTrue(thread.is_alive())
        m.stop_shared('wrk')
        thread.join(3)
        self.assertTrue(exited.is_set())
        self.assertEqual(errors, [])

    def test_status_finds_live_socket_without_requiring_profile_file(self):
        import io
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        with m.connect_manager(path)[0] as keep_alive:
            (self.root / 'profiles' / 'wireguard' / 'wrk.conf').unlink()
            with mock.patch.object(m, 'namespace_exists', return_value=True), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(m.show_status(), 0)
            text = output.getvalue()
            self.assertIn('wrk', text)
            self.assertIn('shared', text)
            self.assertIn('vo_vr123abc-u', text)
        thread.join(3)
        self.assertTrue(exited.is_set())
        self.assertEqual(errors, [])

    def test_status_polling_does_not_restart_idle_timer(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        with m.connect_manager(path)[0]:
            pass
        started = time.monotonic()
        polls = 0
        # Poll through the entire idle interval. The old manager reset its
        # timer after every short-lived status connection and never exited.
        while thread.is_alive() and time.monotonic() - started < 1.6:
            with mock.patch.object(m, 'namespace_exists', return_value=True):
                m.shared_status()
            polls += 1
            time.sleep(0.025)
        self.assertGreater(polls, 4)
        self.assertFalse(thread.is_alive(), 'status must not extend the 0.45s idle deadline')
        self.assertLess(time.monotonic() - started, 1.2)
        self.assertTrue(exited.is_set())
        self.assertFalse(path.exists())
        self.assertEqual(errors, [])

    def test_status_does_not_count_as_application_attachment(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        # A forgotten status socket, even left open by the caller, must not
        # become a lifetime token for the namespace.
        status, data = m.connect_manager(path, purpose='status')
        self.assertEqual(data['profile'], 'wrk')
        try:
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertTrue(exited.is_set())
            self.assertEqual(errors, [])
        finally:
            status.close()

    def test_multiple_applications_with_status_polling(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        with m.connect_manager(path)[0] as app1, m.connect_manager(path)[0] as app2:
            app1.close()
            for _ in range(12):
                with mock.patch.object(m, 'namespace_exists', return_value=True):
                    self.assertEqual(len(m.shared_status()), 1)
                time.sleep(0.06)
            self.assertTrue(thread.is_alive(), 'second app must still retain namespace')
        # The timer only begins after app2 disconnects, regardless of status.
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertTrue(exited.is_set())
        self.assertEqual(errors, [])

    def test_half_open_handshake_does_not_pin_namespace(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(str(path))
            # Never send the protocol purpose: a stuck connector cannot count
            # as an attached application or delay shared idle expiration.
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertTrue(exited.is_set())
            self.assertEqual(errors, [])
        finally:
            sock.close()

    def test_status_socket_does_not_block_stop(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        status, _ = m.connect_manager(path, purpose='status')
        try:
            self.assertEqual(m.stop_shared('wrk'), 0)
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertTrue(exited.is_set())
            self.assertEqual(errors, [])
        finally:
            status.close()

    def test_fragmented_handshake_and_unexpected_protocol(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(path))
            sock.sendall(b'att')
            time.sleep(0.03)
            sock.sendall(b'ach\n')
            sock.settimeout(1)
            self.assertIn(b'"ok": true', sock.recv(8192))
            self.assertTrue(thread.is_alive())
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as bad:
            bad.connect(str(path))
            bad.sendall(b'invalid\n')
            bad.settimeout(1)
            self.assertEqual(bad.recv(8192), b'')
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertTrue(exited.is_set())
        self.assertEqual(errors, [])

    def test_sigkill_of_application_client_releases_attachment(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        script = r"""import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(b'attach\n')
response = bytearray()
while not response.endswith(b'\n'):
    block = s.recv(4096)
    if not block:
        raise RuntimeError('manager failed to greet')
    response.extend(block)
print('attached', flush=True)
time.sleep(3600)
"""
        keeper, _ = m.connect_manager(path)
        try:
            proc = subprocess.Popen([sys.executable, '-c', script, str(path)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(proc.stdout.readline().strip(), 'attached',
                             proc.stderr.read() if proc.poll() is not None else 'child still running')
        finally:
            keeper.close()
        try:
            self.assertTrue(thread.is_alive())
            proc.kill()  # No finally block runs in the killed client.
            self.assertNotEqual(proc.wait(timeout=3), 0)
            thread.join(2)
            self.assertFalse(thread.is_alive(), 'kernel EOF must release crashed client')
            self.assertTrue(exited.is_set())
            self.assertEqual(errors, [])
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.communicate(timeout=3)

    def test_changed_profile_must_not_silently_reuse_old_tunnel(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths('wrk')
        with m.connect_manager(path)[0]:
            new_src = self.root / 'profiles' / 'wireguard' / 'wrk.conf'
            new_src.write_text('changed')
            with self.assertRaisesRegex(ValueError, 'Profile wrk changed'):
                m.ensure_manager('wrk', 'wireguard', new_src)
        thread.join(3)
        self.assertTrue(exited.is_set())
        self.assertEqual(errors, [])


if __name__ == '__main__':
    unittest.main()
