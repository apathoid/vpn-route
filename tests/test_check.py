"""Command-level VPN reachability probes; no host network or root required."""
import contextlib
import importlib.util
import io
import json
import os
import shlex
import signal
import threading
import time
import socket
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest import mock

MODULE = (Path(__file__).resolve().parents[1] / "src") / 'cli.py'
spec = importlib.util.spec_from_file_location('vpnroute_check', MODULE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.check_modules_path()
from check_control import CheckCancellation


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for directory in ('wireguard', 'amneziawg', 'proxy', 'routes'):
            (self.root / directory).mkdir()
        (self.root / 'wireguard' / 'wrk.conf').write_text(
            '[Interface]\nAddress=10.0.0.2/24\n'
            '[Peer]\nEndpoint = work.example:51820 #comment\n')
        (self.root / 'amneziawg' / 'awg.conf').write_text(
            '[Interface]\nJc = 1\n[Peer]\nEndpoint = awg.example:51888\n')
        (self.root / 'proxy' / 'prox.json').write_text(json.dumps({
            'type': 'trojan', 'server': 'proxy.example', 'server_port': 443, 'password': 'secret'}))
        (self.root / 'routes' / 'combo.json').write_text(json.dumps({
            'version': 1, 'connections': {'work': 'wrk', 'personal': 'prox'}}))
        env = mock.patch.dict(os.environ, {'VPN_ROUTE_PROFILE_DIR': str(self.root), 'XDG_STATE_HOME': str(self.root / 'state')})
        env.start()
        self.addCleanup(env.stop)

    def test_isolated_check_uses_one_catalog_and_observes_cleanup_after_exit(self):
        for cleanup_failed in (False, True):
            with self.subTest(cleanup_failed=cleanup_failed):
                session = {"namespace": "fixture"}

                @contextlib.contextmanager
                def tunnel(*args, **kwargs):
                    yield session
                    if cleanup_failed:
                        session["guardian_cleanup_failed"] = True

                with mock.patch.object(m, "profiles", wraps=m.profiles) as discovery, \
                     mock.patch.object(m, "tunnel_session", side_effect=tunnel), \
                     mock.patch.object(m, "isolated_registration", return_value=contextlib.nullcontext()), \
                     mock.patch.object(m, "run_user_application", return_value=0), \
                     contextlib.redirect_stderr(io.StringIO()) as log:
                    self.assertEqual(m.main(["check", "wrk"]), int(cleanup_failed))
                    discovery.assert_called_once_with()
                    self.assertEqual(m.run(["--isolated", "wrk", "--", "true"]), 0)
                self.assertEqual("Tunnel cleanup failed" in log.getvalue(), cleanup_failed)

    def test_group_passes_same_captured_catalog_and_continues_after_cleanup_failure(self):
        expected = self.make_group()
        calls = []

        def launch(argv, *, entries, diagnostic):
            calls.append((argv[1], entries))
            if argv[1] == expected[0]:
                diagnostic["cleanup_failed"] = True
            return 0

        with mock.patch.object(m, "profiles", wraps=m.profiles) as discovery, \
             mock.patch.object(m, "run", side_effect=launch), \
             contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(m.main(["check", "xeovo"]), 1)
        discovery.assert_called_once_with()
        self.assertEqual([name for name, _ in calls], expected)
        self.assertTrue(all(entries is calls[0][1] for _, entries in calls))
        self.assertIn("Tunnel cleanup failed", log.getvalue())
        self.assertNotIn("connectivity check failed", log.getvalue())
        self.assertIn("4 passed · 1 failed · 5/5 checked", log.getvalue())

    def test_shared_check_observes_disconnect_but_does_not_stop_manager(self):
        for disconnected in (False, True):
            conn = mock.Mock()
            if disconnected:
                conn.recv.return_value = b""
            else:
                conn.recv.side_effect = BlockingIOError
            with self.subTest(disconnected=disconnected), \
                 mock.patch.object(m, "profiles", wraps=m.profiles) as discovery, \
                 mock.patch.object(m, "ensure_manager", return_value=(conn, {"namespace": "fixture"})), \
                 mock.patch.object(m, "tunnel_session") as tunnel, \
                 mock.patch.object(m, "run_user_application", return_value=0), \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(m.main(["check", "--shared", "wrk"]), int(disconnected))
                discovery.assert_called_once_with()
                tunnel.assert_not_called()
                conn.close.assert_called_once_with()

    def test_check_timing_is_opt_in_and_does_not_include_credentials(self):
        for enabled in ("0", "1"):
            with mock.patch.dict(os.environ, {"VPN_ROUTE_DEBUG_TIMING": enabled}), \
                 mock.patch.object(m, "run", return_value=0), \
                 contextlib.redirect_stderr(io.StringIO()) as log:
                self.assertEqual(m.main(["check", "wrk"]), 0)
            output = log.getvalue()
            for stage in ("profile/discovery", "total"):
                self.assertEqual(f"timing {stage} " in output, enabled == "1")
            self.assertNotIn("secret", output)

    def test_actual_session_timing_and_guardian_outcome_with_rootless_fixture(self):
        self._exercise_actual_session()

    def test_guardian_cleanup_failure_with_diagnostic_fifo_is_nonblocking(self):
        # Exercise the actual check -> run -> tunnel_session teardown in a
        # separate process so a regressed blocking reader cannot hang CI.
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "CheckTests._exercise_guardian_fifo"],
            capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def _exercise_guardian_fifo(self):
        self._exercise_actual_session(fifo=True)

    def _exercise_actual_session(self, *, fifo=False):
        runtime = self.root / "runtime"
        runtime.mkdir(mode=0o700)
        cases = ((0, 1, 1),) if fifo else ((0, 0, 0), (0, 1, 1), (22, 1, 22))
        for app_status, guardian_status, expected in cases:
            with self.subTest(app_status=app_status, guardian_status=guardian_status):
                readers = set()

                def launch(argv, **kwargs):
                    # Fake only the external guardian; execute the actual
                    # tunnel_session lifecycle, FIFO and runtime outcome path.
                    args = shlex.split(argv[-1])
                    self.assertEqual(args[-2:], ["hold", "--timing"])
                    work = Path(args[2]).parent
                    fd = os.open(args[7], os.O_RDONLY | os.O_NONBLOCK)
                    readers.add(fd)
                    (work / "helper-ready").touch()
                    (work / "session-ready").touch()

                    def finish():
                        self.assertEqual(os.read(fd, 64), b"stop\n")
                        if fifo:
                            os.mkfifo(work / "privileged.log", 0o600)
                        else:
                            (work / "privileged.log").write_text(
                                "secret-native-log\n"
                                "vpn-route: timing teardown/forwarding 0.02s\n"
                                "vpn-route: timing teardown/backend 0.13s\n"
                                "vpn-route: timing teardown/interface 0.01s\n"
                                "vpn-route: timing teardown/unknown 0.02s\n"
                                "vpn-route: timing teardown/backend secret\n")
                        os.close(fd)
                        readers.remove(fd)
                        return guardian_status

                    guardian = mock.Mock(pid=os.getpid())
                    guardian.poll.return_value = None
                    guardian.wait.side_effect = finish
                    return guardian

                def prepare(src, work):
                    return work / "config.conf", "192.0.2.1", 51820, "udp", ""

                try:
                    with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime),
                            "VPN_ROUTE_SESSION_BIN": "/fixture/session",
                            "VPN_ROUTE_VOPONO_BIN": "/fixture/vopono",
                            "VPN_ROUTE_PROBE_URL": "", "VPN_ROUTE_DEBUG_TIMING": "1"}), \
                         mock.patch.object(m, "read_wireguard", side_effect=prepare), \
                         mock.patch.object(m.subprocess, "Popen", side_effect=launch), \
                         mock.patch.object(m, "run_user_application", return_value=app_status), \
                         contextlib.redirect_stderr(io.StringIO()) as log:
                        self.assertEqual(m.main(["check", "wrk"]), expected)
                    output = log.getvalue()
                    for stage in ("profile/discovery", "profile/capture", "prepare/resolve",
                                  "namespace/firewall/startup", "application", "teardown", "total"):
                        self.assertRegex(output, rf"timing {stage} [0-9]+\.[0-9]{{3}}s")
                    for stage in ("forwarding", "backend", "interface"):
                        if fifo:
                            self.assertNotIn(f"timing teardown/{stage}", output)
                        else:
                            self.assertRegex(output, rf"timing teardown/{stage} [0-9]+\.[0-9]{{2}}s")
                    if fifo:
                        self.assertIn("Namespace guardian cleanup failed", output)
                        self.assertIn("FAIL wrk", output)
                    self.assertNotIn("timing teardown/unknown", output)
                    self.assertEqual("Tunnel cleanup failed" in output, bool(guardian_status))
                    self.assertEqual("connectivity check failed" in output, bool(app_status))
                    self.assertNotIn("secret", output)
                    self.assertFalse(readers)
                finally:
                    for fd in readers:
                        os.close(fd)

    def test_diagnostic_reader_rejects_nonregular_objects_in_subprocess(self):
        regular = self.root / "regular"
        regular.write_bytes(b"vpn-route: sing-box exited unexpectedly\n")
        no_writer = self.root / "no-writer"
        with_writer = self.root / "with-writer"
        os.mkfifo(no_writer)
        os.mkfifo(with_writer)
        regular_link = self.root / "regular-link"
        regular_link.symlink_to(regular)
        fifo_link = self.root / "fifo-link"
        fifo_link.symlink_to(no_writer)
        socket_path = self.root / "socket"
        # A writer with actual pending bytes must not turn a FIFO into a log.
        with contextlib.ExitStack() as stack:
            reader = os.open(with_writer, os.O_RDONLY | os.O_NONBLOCK)
            stack.callback(os.close, reader)
            writer = os.open(with_writer, os.O_WRONLY | os.O_NONBLOCK)
            stack.callback(os.close, writer)
            os.write(writer, regular.read_bytes())
            sock = stack.enter_context(socket.socket(socket.AF_UNIX))
            sock.bind(str(socket_path))
            objects = [no_writer, with_writer, regular_link, fifo_link,
                       self.root / "missing", self.root, socket_path, Path("/dev/null")]
            program = r"""
import importlib.util
import os
import sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("vpnroute_fixture", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
os.environ["VPN_ROUTE_DEBUG_TIMING"] = "1"
for value in sys.argv[2:]:
    path = Path(value)
    assert m.read_diagnostic_tail(path) == b"", value
    assert m.safe_startup_reason([path]) is None, value
    m.emit_teardown_timings(path)
"""
            result = subprocess.run(
                [sys.executable, "-c", program, str(MODULE), *map(str, objects)],
                capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stderr, "")
            # No diagnostic reader consumed bytes from the active FIFO.
            self.assertEqual(os.read(reader, 4096), regular.read_bytes())

    def test_diagnostic_reader_bounds_and_offsets(self):
        path = self.root / "diagnostic.log"
        data = b"old\n" + b"x" * 17000 + b"\nnew\n"
        path.write_bytes(data)
        self.assertEqual(m.read_diagnostic_tail(path), data[-16384:])
        self.assertEqual(m.read_diagnostic_tail(path, offset=len(data)-4), b"new\n")
        self.assertEqual(m.read_diagnostic_tail(path, offset=len(data)), b"")
        self.assertEqual(m.read_diagnostic_tail(path, offset=len(data)+100), b"")
        with mock.patch.object(m.os, "open", side_effect=PermissionError):
            self.assertEqual(m.read_diagnostic_tail(path), b"")
            self.assertIsNone(m.safe_startup_reason([path]))

    def test_diagnostic_reader_closes_descriptor_on_error_and_success(self):
        path = self.root / "diagnostic.log"
        path.write_bytes(b"example")
        real_open = os.open
        for operation in (None, "fstat", "lseek", "read"):
            with self.subTest(operation=operation):
                opened = []

                def track_open(*args, **kwargs):
                    fd = real_open(*args, **kwargs)
                    opened.append(fd)
                    return fd

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(m.os, "open", side_effect=track_open))
                    if operation:
                        stack.enter_context(mock.patch.object(m.os, operation, side_effect=OSError))
                    self.assertEqual(m.read_diagnostic_tail(path), b"" if operation else b"example")
                self.assertEqual(len(opened), 1)
                with self.assertRaises(OSError):
                    os.fstat(opened[0])

    def test_diagnostic_allowlists_priority_offsets_and_secrets(self):
        path = self.root / "diagnostic.log"
        old = b"vpn-route: sing-box exited unexpectedly\n"
        path.write_bytes(old)
        self.assertEqual(m.safe_startup_reason([path]), "sing-box exited unexpectedly")
        self.assertIsNone(m.safe_startup_reason([path], offset=len(old)))
        path.write_bytes(old + b"secret-native-output\n"
                         b"vpn-route: namespace egress closure unconfirmed\n"
                         b"vpn-route: backend process cleanup failed\n")
        self.assertEqual(m.safe_startup_reason([path], offset=len(old)),
                         "namespace egress closure unconfirmed")
        path.write_bytes(old + b"vpn-route: backend process cleanup failed\n")
        self.assertEqual(m.safe_startup_reason([path], offset=len(old)),
                         "backend process cleanup failed")
        path.write_bytes(old + b"secret-native-output\n"
                         b"vpn-route: timing teardown/backend 0.12s\n"
                         b"vpn-route: timing teardown/unknown 0.12s\n"
                         b"vpn-route: timing teardown/backend secret\n")
        self.assertIsNone(m.safe_startup_reason([path], offset=len(old)))
        with mock.patch.dict(os.environ, {"VPN_ROUTE_DEBUG_TIMING": "1"}), \
             contextlib.redirect_stderr(io.StringIO()) as log:
            m.emit_teardown_timings(path)
        self.assertEqual(log.getvalue(), "vpn-route: timing teardown/backend 0.12s\n")

    def test_standalone_startup_diagnostics_keep_bounded_regular_log_only(self):
        runtime = self.root / "runtime"
        runtime.mkdir(mode=0o700)
        for name, backend in (("wrk", "read_wireguard"), ("awg", "read_amneziawg")):
            with self.subTest(name=name):
                def launch(argv, **kwargs):
                    work = Path(shlex.split(argv[-1])[2]).parent
                    (work / "privileged.log").write_bytes(b"x" * 20000 + b"native diagnostic tail\n")
                    # The other log was already opened by tunnel_session.
                    # Replace its path with a symlink; never follow it.
                    (work / "vopono.log").unlink()
                    target = self.root / "outside.log"
                    target.write_text("outside-secret")
                    (work / "vopono.log").symlink_to(target)
                    guardian = mock.Mock(pid=os.getpid(), stdin=None)
                    guardian.poll.return_value = 1
                    guardian.wait.return_value = 1
                    return guardian

                def prepare(src, work):
                    return work / "config.conf", "192.0.2.1", 51820, "udp", ""

                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime),
                        "VPN_ROUTE_SESSION_BIN": "/fixture/session",
                        "VPN_ROUTE_VOPONO_BIN": "/fixture/vopono",
                        "VPN_ROUTE_PROBE_URL": ""}), \
                     mock.patch.object(m, backend, side_effect=prepare), \
                     mock.patch.object(m.subprocess, "Popen", side_effect=launch), \
                     mock.patch.object(m, "run_user_application") as app, \
                     contextlib.redirect_stderr(io.StringIO()) as output:
                    self.assertEqual(m.main(["check", "--verbose", name]), 1)
                app.assert_not_called()
                message = output.getvalue()
                self.assertIn("Namespace guardian did not become ready", message)
                self.assertIn("native diagnostic tail", message)
                self.assertNotIn("outside-secret", message)
                diagnostic = message.split("Namespace guardian did not become ready.", 1)[1].split("\n[01/01]", 1)[0]
                self.assertLessEqual(len(diagnostic), 6100)

    def test_https_check_is_ephemeral_by_default_and_never_dumps_html(self):
        with mock.patch.object(m, 'run', return_value=0) as launch, \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(m.main(['check', 'wrk']), 0)
        params = launch.call_args.args[0]
        self.assertEqual(params[:3], ['--isolated', 'wrk', '--'])
        self.assertEqual(params[3], 'curl')
        self.assertIn('https://example.com/', params)
        self.assertIn('--noproxy', params)
        self.assertIn('--fail', params)
        self.assertIn('--max-time', params)
        self.assertEqual(params[params.index('--output') + 1], '/dev/null')
        self.assertEqual(params[-2:], ['--', 'https://example.com/'])

    def test_custom_url_nested_profile_shared_and_timeout(self):
        (self.root / 'wireguard' / 'region').mkdir()
        (self.root / 'wireguard' / 'region' / 'eu.conf').write_text('stub')
        with mock.patch.object(m, 'run', return_value=0) as launch, \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(m.main(['check', '--shared', '--url', 'http://intranet.example/check',
                                     '--timeout', '12', 'region', 'eu']), 0)
        params = launch.call_args.args[0]
        self.assertEqual(params[:3], ['--shared', 'region/eu', '--'])
        self.assertEqual(params[params.index('--max-time') + 1], '12')
        self.assertEqual(params[-1], 'http://intranet.example/check')

    def test_connectivity_diagnostic_preserves_application_or_launcher_status(self):
        # 22 is curl's HTTP failure; 2 can be a privileged entry rejection
        # before curl runs. Neither status is reinterpreted by the check.
        for status in (22, 2):
            with self.subTest(status=status), \
                 mock.patch.object(m, 'run', return_value=status), \
                 contextlib.redirect_stderr(io.StringIO()) as log:
                self.assertEqual(m.main(['check', '--verbose', 'wrk']), status)
            self.assertIn("connectivity check failed; see diagnostics above", log.getvalue())
            self.assertNotIn("HTTP check failed", log.getvalue())
            self.assertNotIn("see curl diagnostics", log.getvalue())

    def test_invalid_url_or_timeout_prevents_launch(self):
        invalid = ['ftp://server/file', 'https://u:p@example.com',
                   'https://example.com:99999', 'https://example.com/#token',
                   'https://example.com/\n--output', '//example.com',
                   'https://example.com:0', 'https://']
        for url in invalid:
            with self.subTest(url=url), mock.patch.object(m, 'run') as launch:
                with self.assertRaises(ValueError):
                    m.main(['check', '--url', url, 'wrk'])
                launch.assert_not_called()
        for timeout in ('0', '61'):
            with self.subTest(timeout=timeout), mock.patch.object(m, 'run') as launch:
                with self.assertRaises(ValueError):
                    m.main(['check', '--timeout', timeout, 'wrk'])
                launch.assert_not_called()

    def test_icmp_endpoint_check_for_wireguard_aws_and_proxy(self):
        mapping = {'work.example': '192.0.2.1', 'awg.example': '192.0.2.2',
                   'proxy.example': '192.0.2.3'}
        fake = mock.Mock(returncode=0)
        for name, ip in [('wrk', '192.0.2.1'), ('awg', '192.0.2.2'), ('prox', '192.0.2.3')]:
            with self.subTest(name=name), \
                 mock.patch.object(m, 'resolve_ipv4', side_effect=lambda host: mapping[host]), \
                 mock.patch.object(CheckCancellation, 'foreground', return_value=fake.returncode) as ping, \
                 mock.patch.object(m, 'run') as launch, \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(m.main(['check', '--verbose', '--ping-server', name]), 0)
                ping.assert_called_once()
                args = ping.call_args.args[0]
                self.assertEqual(args[:6], ['ping', '-4', '-n', '-c', '1', '-W'])
                self.assertEqual(args[-1], ip)
                self.assertIn('ICMP reply', output.getvalue())
                self.assertIn('not a VPN handshake', output.getvalue())
                launch.assert_not_called()

    def test_composite_probes_each_server_and_returns_failure(self):
        mapping = {'work.example': '192.0.2.1', 'proxy.example': '192.0.2.3'}
        replies = [mock.Mock(returncode=0), mock.Mock(returncode=1)]
        with mock.patch.object(m, 'resolve_ipv4', side_effect=lambda host: mapping[host]), \
             mock.patch.object(CheckCancellation, 'foreground', side_effect=[r.returncode for r in replies]) as ping, \
             mock.patch.object(m, 'run') as launch, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(m.main(['check', '--verbose', '--ping-server', 'combo']), 1)
        self.assertEqual(ping.call_count, 2)
        self.assertIn('work: 192.0.2.1:51820 ICMP reply', output.getvalue())
        self.assertIn('personal: 192.0.2.3:443 ICMP no reply', output.getvalue())
        launch.assert_not_called()

    def test_ping_server_rejects_incompatible_options_and_bad_refs(self):
        with self.assertRaises(ValueError):
            m.main(['check', '--ping-server', '--shared', 'wrk'])
        with self.assertRaises(ValueError):
            m.main(['check', '--ping-server', '--url', 'https://elsewhere.example/', 'wrk'])
        with self.assertRaises(ValueError):
            m.main(['check', '--ping-server', '--url', m.DEFAULT_CHECK_URL, 'wrk'])
        (self.root / 'routes' / 'combo.json').write_text(json.dumps({
            'version': 1, 'connections': {'work': 'wrk', 'personal': 'missing'}}))
        self.assertEqual(m.main(['check', '--ping-server', 'combo']), 1)

    def make_group(self):
        """Build one public group spanning backends and nested folders."""
        for directory in ('proxy/xeovo/europe', 'wireguard/xeovo',
                          'amneziawg/xeovo', 'routes/xeovo'):
            (self.root / directory).mkdir(parents=True)
        (self.root / 'proxy' / 'xeovo' / 'de.json').write_text(json.dumps({
            'type': 'vless', 'server': 'de.proxy.example', 'server_port': 443}))
        (self.root / 'proxy' / 'xeovo' / 'europe' / 'uk.json').write_text(json.dumps({
            'type': 'shadowsocks', 'server': 'uk.proxy.example', 'server_port': 8388}))
        (self.root / 'wireguard' / 'xeovo' / 'work.conf').write_text(
            '[Peer]\nEndpoint = work.example:51820\n')
        (self.root / 'amneziawg' / 'xeovo' / 'wg.conf').write_text(
            '[Peer]\nEndpoint = awg.example:51888\n')
        (self.root / 'routes' / 'xeovo' / 'split.json').write_text(json.dumps({
            'version': 1, 'connections': {'work': 'xeovo/work', 'personal': 'xeovo/de'}}))
        return ['xeovo/de', 'xeovo/europe/uk', 'xeovo/split', 'xeovo/wg', 'xeovo/work']

    def test_http_group_checks_all_descendants_without_shared_managers(self):
        expected = self.make_group()
        with mock.patch.object(m, 'run', side_effect=[0, 22, 0, 0, 0]) as launch, \
             contextlib.redirect_stderr(io.StringIO()) as log:
            result = m.main(['check', 'xeovo'])
        self.assertEqual(result, 1)
        self.assertEqual(launch.call_count, len(expected))
        self.assertEqual([call.args[0][1] for call in launch.call_args_list], expected)
        for call in launch.call_args_list:
            self.assertEqual(call.args[0][0], '--isolated')
            self.assertEqual(call.args[0][2:4], ['--', 'curl'])
        self.assertIn('FAIL europe/uk', log.getvalue())
        self.assertIn('4 passed · 1 failed · 5/5 checked', log.getvalue())

    def test_ping_group_includes_proxy_amneziawg_wireguard_and_composite(self):
        expected = self.make_group()
        mapping = {'de.proxy.example': '192.0.2.1', 'uk.proxy.example': '192.0.2.2',
                   'work.example': '192.0.2.3', 'awg.example': '192.0.2.4'}
        with mock.patch.object(m, 'resolve_ipv4', side_effect=lambda host: mapping[host]), \
             mock.patch.object(CheckCancellation, 'foreground', return_value=0) as ping, \
             mock.patch.object(m, 'run') as launch, \
             contextlib.redirect_stderr(io.StringIO()) as log, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(m.main(['check', '--verbose', '--ping-server', 'xeovo']), 0)
        self.assertEqual(ping.call_count, 6)  # composite has two endpoints
        self.assertIn('xeovo/de: 192.0.2.1:443 ICMP reply', output.getvalue())
        self.assertIn('xeovo/europe/uk: 192.0.2.2:8388 ICMP reply', output.getvalue())
        self.assertIn('5 passed · 0 failed · 5/5 checked', log.getvalue())
        launch.assert_not_called()

    def test_group_can_select_subdirectory_by_slash_or_space(self):
        self.make_group()
        for args in (['xeovo/europe'], ['xeovo', 'europe']):
            with self.subTest(args=args), mock.patch.object(m, 'run', return_value=0) as launch, \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(m.main(['check', *args]), 0)
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args[0][1], 'xeovo/europe/uk')

    def test_exact_profile_wins_collision_unless_explicit_group(self):
        expected = self.make_group()
        (self.root / 'proxy' / 'xeovo.json').write_text('{}')
        with mock.patch.object(m, 'run', return_value=0) as launch, \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(m.main(['check', 'xeovo']), 0)
        launch.assert_called_once()
        self.assertEqual(launch.call_args.args[0][1], 'xeovo')
        with mock.patch.object(m, 'run', return_value=0) as launch, \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(m.main(['check', '--group', 'xeovo']), 0)
        self.assertEqual([call.args[0][1] for call in launch.call_args_list], expected)

    def test_group_keeps_running_after_invalid_profile_or_failed_probe(self):
        self.make_group()
        (self.root / 'proxy' / 'xeovo' / 'de.json').write_text('invalid json')
        mapping = {'uk.proxy.example': '192.0.2.2', 'work.example': '192.0.2.3',
                   'awg.example': '192.0.2.4'}
        with mock.patch.object(m, 'resolve_ipv4', side_effect=lambda host: mapping[host]), \
             mock.patch.object(CheckCancellation, 'foreground', side_effect=[1] * 5) as ping, \
             contextlib.redirect_stderr(io.StringIO()) as log, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(['check', '--ping-server', '--group', 'xeovo']), 1)
        self.assertEqual(ping.call_count, 3)  # uk + awg + work; composite fails on de
        self.assertIn('xeovo/de:', log.getvalue())
        self.assertIn('xeovo/split:', log.getvalue())
        self.assertIn('0 passed · 5 failed · 5/5 checked', log.getvalue())

    def test_group_rejects_unknown_or_missing_group_without_launch(self):
        self.make_group()
        for args in (['--group', 'wrk'], ['xeovo2'], ['--group', 'xeovo2'],
                     ['--group', 'xeovo', 'europe', 'missing']):
            with self.subTest(args=args), mock.patch.object(m, 'run') as launch:
                with self.assertRaises(ValueError):
                    m.main(['check', *args])
                launch.assert_not_called()

    def test_invalid_group_options_validate_before_launch(self):
        self.make_group()
        for args in (['--timeout', '0', 'xeovo'],
                     ['--url', 'ftp://example.com', 'xeovo'],
                     ['--ping-server', '--url', 'https://example.com', 'xeovo'],
                     ['--ping-server', '--shared', 'xeovo']):
            with self.subTest(args=args), mock.patch.object(m, 'run') as launch, \
                 mock.patch.object(CheckCancellation, 'foreground') as ping:
                with self.assertRaises(ValueError):
                    m.main(['check', *args])
                launch.assert_not_called()
                ping.assert_not_called()

    def test_group_completion_offers_directory_and_flag_without_dns(self):
        self.make_group()
        with mock.patch.object(m, 'resolve_ipv4', side_effect=AssertionError('DNS called')), \
             mock.patch.object(m.subprocess, 'run', side_effect=AssertionError('network called')):
            options = [value for _, value, _ in m.completion_suggestions(['check'])]
            self.assertIn('xeovo', options)
            self.assertIn('--group', options)
            children = [value for _, value, _ in m.completion_suggestions(['check', '--group', 'xeovo'])]
            self.assertIn('de', children)
            self.assertIn('europe', children)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(m.main(['check', '--help']), 0)
        self.assertIn('--group', output.getvalue())
        self.assertIn('all descendant profiles', output.getvalue())

    def test_autocompletion_and_help_do_not_touch_network(self):
        with mock.patch.object(m, 'resolve_ipv4', side_effect=AssertionError('DNS called')), \
             mock.patch.object(m.subprocess, 'run', side_effect=AssertionError('network called')):
            opts = [entry[1] for entry in m.completion_suggestions(['check'])]
            self.assertIn('--ping-server', opts)
            self.assertIn('--shared', opts)
            self.assertIn('wrk', opts)
            profiles = [entry[1] for entry in m.completion_suggestions(['check', '--timeout', '15'])]
            self.assertIn('combo', profiles)
            profiles = [entry[1] for entry in m.completion_suggestions(['check', '--ping-server'])]
            self.assertIn('awg', profiles)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(m.main(['check', '--help']), 0)
            self.assertIn('usage: vpn-route check', output.getvalue())


    def test_group_summary_lists_successes_and_failures_separately(self):
        expected = self.make_group()
        with mock.patch.object(m, 'run', side_effect=[0, 22, 0, 7, 0]), \
             contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(m.main(['check', 'xeovo']), 1)
        output = log.getvalue()
        self.assertNotIn('\033[', output)  # auto is plain on redirected streams
        self.assertIn('3 passed · 2 failed · 5/5 checked', output)
        lines = [line for line in output.splitlines() if line.startswith('[')]
        self.assertEqual(len(lines), len(expected))
        for index, (name, status) in enumerate(zip(expected, ('PASS','FAIL','PASS','FAIL','PASS')), 1):
            self.assertIn(f'[{index:02d}/05]', lines[index-1])
            self.assertIn(f'{status} {name.removeprefix("xeovo/")}', lines[index-1])
        self.assertIn('5 results saved', output)

    def test_all_success_and_all_failure_summary_are_explicit(self):
        self.make_group()
        for status, expected_return, summary in ((0, 0, ('5 passed', '0 failed')),
                                                  (28, 1, ('0 passed', '5 failed'))):
            with self.subTest(status=status), mock.patch.object(m, 'run', return_value=status), \
                 contextlib.redirect_stderr(io.StringIO()) as log:
                self.assertEqual(m.main(['check', '--group', 'xeovo']), expected_return)
            output = log.getvalue()
            self.assertIn(summary[0], output)
            self.assertIn(summary[1], output)
            self.assertEqual(sum(line.startswith('[') for line in output.splitlines()), 5)
            self.assertEqual(output.count(' FAIL '), 5 if status else 0)

    def test_color_always_highlights_successes_failures_and_summary_even_when_redirected(self):
        self.make_group()
        with mock.patch.object(m, 'run', side_effect=[0, 22, 0, 0, 0]), \
             contextlib.redirect_stderr(io.StringIO()) as log, \
             mock.patch.dict(os.environ, {'NO_COLOR': '1', 'TERM': 'dumb'}):
            self.assertEqual(m.main(['check', '--color=always', 'xeovo']), 1)
        output = log.getvalue()
        self.assertRegex(output, r'\x1b\[[0-9;]+m✓ PASS\x1b\[0m')
        self.assertRegex(output, r'\x1b\[[0-9;]+m× FAIL\x1b\[0m')
        self.assertIn('4 passed · 1 failed', output)
        self.assertNotIn('\x1b[?25', output)

    def test_auto_color_only_on_terminals_and_respects_env(self):
        class FakeTty(io.StringIO):
            def isatty(self):
                return True

        for env, colored in (({'TERM': 'xterm-256color', 'NO_COLOR': '', 'CLICOLOR': '1'}, True),
                             ({'TERM': 'xterm-256color', 'NO_COLOR': '1', 'CLICOLOR': '1'}, False),
                             ({'TERM': 'xterm-256color', 'NO_COLOR': '', 'CLICOLOR': '0'}, False),
                             ({'TERM': 'dumb', 'NO_COLOR': '', 'CLICOLOR': '1'}, False)):
            with self.subTest(env=env), mock.patch.dict(os.environ, env), \
                 mock.patch.object(m, 'run', return_value=0), \
                 contextlib.redirect_stderr(FakeTty()) as log:
                self.assertEqual(m.main(['check', '--output', 'plain', 'wrk']), 0)
            self.assertEqual('\x1b[' in log.getvalue(), colored)
            self.assertIn('wrk', log.getvalue())
            self.assertNotIn('\x1b[?25', log.getvalue())

    def test_color_never_and_no_color_force_plain_text_in_tty(self):
        class FakeTty(io.StringIO):
            def isatty(self):
                return True

        for flag in ('--no-color', '--color=never'):
            with self.subTest(flag=flag), mock.patch.object(m, 'run', return_value=22), \
                 contextlib.redirect_stderr(FakeTty()) as log:
                self.assertEqual(m.main(['check', '--verbose', flag, 'wrk']), 22)
            self.assertIn('FAIL wrk', log.getvalue())
            self.assertNotIn('\033[', log.getvalue())

    def test_ping_endpoint_results_use_same_color_policy(self):
        with mock.patch.object(m, 'resolve_ipv4', return_value='192.0.2.5'), \
             mock.patch.object(CheckCancellation, 'foreground', return_value=0), \
             contextlib.redirect_stdout(io.StringIO()) as output, \
             contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(m.main(['check', '--verbose', '--color=always', '--ping-server', 'prox']), 0)
        self.assertIn('\033[32mICMP reply\033[0m', output.getvalue())
        self.assertRegex(log.getvalue(), r'\x1b\[[0-9;]+m✓ PASS\x1b\[0m')

    def test_check_completion_and_help_offer_color_controls(self):
        choices = m.completion_suggestions(['check', '--color'])
        self.assertEqual([value for _, value, _ in choices], ['auto', 'always', 'never'])
        with contextlib.redirect_stdout(io.StringIO()) as help_out:
            self.assertEqual(m.main(['check', '--help']), 0)
        text = help_out.getvalue()
        self.assertIn('--color {auto,always,never}', text)
        self.assertIn('--no-color', text)
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                m.main(['check', '--color', 'invalid', 'wrk'])

    def test_isolated_guardian_cancellation_startup_and_teardown(self):
        # Actual CLI tunnel context, FIFO, registration and child wait.
        # Only the external vopono/guardian and network preparation are fake.
        runtime=self.root/"runtime"
        runtime.mkdir(mode=0o700)
        real_popen=subprocess.Popen
        from check_state import CheckStore
        for phase in ("startup","teardown"):
            for sig in (signal.SIGINT,signal.SIGTERM):
                with self.subTest(phase=phase,sig=sig):
                    gate=self.root/"gate"
                    released=self.root/"released"
                    done=self.root/"done"
                    for p in (gate,released,done):
                        p.unlink(missing_ok=True)
                    children=[]
                    script = """
import os,sys,time
from pathlib import Path
work,gate,released,done=map(Path,sys.argv[1:5])
phase=sys.argv[5]
fd=os.open(work/'stop.fifo',os.O_RDONLY|os.O_NONBLOCK)
if phase=='startup':
    gate.touch()
else:
    (work/'helper-ready').touch()
    (work/'session-ready').touch()
while True:
    try:
        if os.read(fd,64)==b'stop\\n':
            break
    except BlockingIOError:
        pass
    time.sleep(.01)
if phase=='teardown':
    gate.touch()
# Both phases hold the child until the second signal has been delivered.
while not released.exists():
    time.sleep(.01)
(work/'privileged.log').write_text('private-sentinel\\nvpn-route: namespace egress closure unconfirmed\\nvpn-route: scoped forwarding cleanup failed\\n')
os.close(fd)
done.touch()
sys.exit(1)
"""
                    def launch(argv,**kwargs):
                        args=shlex.split(argv[-1])
                        work=Path(args[2]).parent
                        child=real_popen([sys.executable,"-c",script,str(work),str(gate),
                                          str(released),str(done),phase],**kwargs)
                        children.append(child)
                        return child
                    stop=threading.Event()
                    def interrupt():
                        deadline=time.monotonic()+8
                        while not stop.is_set() and time.monotonic()<deadline:
                            if gate.exists():
                                os.kill(os.getpid(),sig)
                                time.sleep(.03)
                                os.kill(os.getpid(),sig)
                                break
                            stop.wait(.01)
                        released.touch()
                    sender=threading.Thread(target=interrupt,daemon=True)
                    sender.start()
                    try:
                        with mock.patch.dict(os.environ,{"XDG_RUNTIME_DIR":str(runtime),
                                 "VPN_ROUTE_SESSION_BIN":"/fixture/session","VPN_ROUTE_VOPONO_BIN":"/fixture/vopono",
                                 "VPN_ROUTE_PROBE_URL":"","VPN_ROUTE_DEBUG_TIMING":"0"}), \
                             mock.patch.object(m,"read_wireguard",side_effect=lambda src,work:(work/"config.conf","192.0.2.1",51820,"udp","")), \
                             mock.patch.object(m.subprocess,"Popen",side_effect=launch), \
                             mock.patch.object(m,"run_user_application",return_value=0) as app, \
                             contextlib.redirect_stderr(io.StringIO()) as out:
                            self.assertEqual(m.main(["check","wrk"]),128+sig)
                        self.assertEqual(app.call_count,int(phase=="teardown"))
                        self.assertTrue(done.exists())
                        self.assertIsNotNone(children[0].poll())
                        self.assertIn("Check interrupted",out.getvalue())
                        self.assertIn("namespace egress closure unconfirmed",out.getvalue())
                        self.assertIn("scoped forwarding cleanup failed",out.getvalue())
                        self.assertNotIn("private-sentinel",out.getvalue())
                        self.assertEqual(CheckStore(self.root).read("vpn"),{})
                        self.assertFalse(list((runtime/"vpn-route").glob("vpn-route-tunnel-*")))
                    finally:
                        stop.set()
                        released.touch()
                        sender.join(3)
                        for child in children:
                            if child.poll() is None:
                                child.kill()
                            child.wait()



if __name__ == '__main__':
    unittest.main()
