"""Shared-manager lifecycle and multi-application attachment tests."""
import contextlib
import fcntl
import importlib.util
import os
import io
import shutil
import signal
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

        # Exercise actual Ctrl+C during startup, not just a synthetic exception.
        began.unlink()
        cleaned.unlink()
        done = threading.Event()
        def interrupt():
            deadline = time.monotonic() + 3
            while not done.is_set() and time.monotonic() < deadline:
                if began.exists():
                    os.kill(os.getpid(), signal.SIGINT)
                    return
                done.wait(.02)
        sender = threading.Thread(target=interrupt, daemon=True)
        sender.start()
        try:
            with mock.patch.object(m,"__file__",str(driver)), \
                 mock.patch.object(m,"SHARED_STARTUP_SECONDS",4), \
                 self.assertRaisesRegex(ValueError,"startup cancelled"):
                m.ensure_manager("wrk","wireguard",source)
        finally:
            done.set()
            sender.join(3)
        self.assertTrue(cleaned.exists())
        self.assertFalse(path.exists())
        # The same real manager entrypoint must also unwind when the
        # cancellation originates from check, with both public exit codes.
        for sig in (signal.SIGINT,signal.SIGTERM):
            began.unlink()
            cleaned.unlink()
            done = threading.Event()
            def interrupt_check():
                deadline = time.monotonic() + 5
                while not done.is_set() and time.monotonic() < deadline:
                    if began.exists():
                        os.kill(os.getpid(), sig)
                        return
                    done.wait(.02)
            sender = threading.Thread(target=interrupt_check,daemon=True)
            sender.start()
            try:
                with mock.patch.object(m,"__file__",str(driver)), \
                     mock.patch.object(m,"SHARED_STARTUP_SECONDS",6), \
                     contextlib.redirect_stderr(io.StringIO()) as out:
                    self.assertEqual(m.main(["check","--shared","--no-save","wrk"]),128+sig)
                self.assertIn("Check interrupted",out.getvalue())
                self.assertTrue(cleaned.exists())
                self.assertFalse(path.exists())
            finally:
                done.set()
                sender.join(3)

        # A subsequent independently started manager can serve the same key.
        thread, exited, errors = self.start_manager()
        with m.connect_manager(path)[0]:
            pass
        m.stop_shared("wrk")
        thread.join(3)
        self.assertTrue(exited.is_set())
        self.assertEqual(errors,[])

    def test_actual_manager_guardian_helper_startup_cancel_and_revocation(self):
        source = self.root/"profiles"/"wireguard"/"wrk.conf"
        source.write_text("[Interface]\nAddress=10.0.0.2/24\n[Peer]\nEndpoint=192.0.2.1:51820\n")
        helper = self.root/"helper"
        helper.write_text("#!"+shutil.which("bash")+"\nset -eu\n"
            'root="$FIXTURE_ROOT"; work="$(dirname "$2")"\n'
            'touch "$root/helper-started"\n'
            'if [[ ! -f "$root/allow-ready" ]]; then\n'
            '  cat >/dev/null; touch "$root/cancel-cleaned"; exit 1\n'
            'fi\n'
            'touch "$work/helper-ready"\n'
            'while [[ ! -f "$root/fail" ]]; do sleep .02; done\n'
            'rm "$work/helper-ready"; touch "$root/revoked"\n'
            'while [[ ! -f "$root/release" ]]; do sleep .02; done\n'
            'touch "$root/teardown-done"; exit 1\n')
        helper.chmod(0o700)
        sudo = self.root/"sudo"
        sudo.write_text("#!"+shutil.which("bash")+'\nshift\nexec "$@"\n')
        sudo.chmod(0o700)
        session = self.root/"session"
        source_session = Path(m.__file__).with_name("session.sh")
        session.write_text("#!"+shutil.which("bash")+"\n"+
                           source_session.read_text().replace("/run/wrappers/bin/sudo",str(sudo)))
        session.chmod(0o700)
        vopono = self.root/"vopono"
        vopono.write_text("#!"+sys.executable+"\nimport os,shlex,sys\nargs=shlex.split(sys.argv[-1])\nos.execv(args[0],args)\n")
        vopono.chmod(0o700)
        env = dict(VPN_ROUTE_SESSION_BIN=str(session),VPN_ROUTE_VOPONO_BIN=str(vopono),
                   VPN_ROUTE_PRIVILEGED_BIN=str(helper),VPN_ROUTE_PROBE_URL="",FIXTURE_ROOT=str(self.root))
        children=[]
        real_popen=subprocess.Popen
        def spawn(*args,**kwargs):
            proc=real_popen(*args,**kwargs)
            children.append(proc)
            return proc
        path,_,_=m.session_paths("wrk")
        conn=None
        with mock.patch.dict(os.environ,env), mock.patch.object(m.subprocess,"Popen",side_effect=spawn):
            try:
                # The actual child has entered the guardian before the
                # deadline. Cancellation must close its existing FIFO.
                with mock.patch.object(m,"SHARED_STARTUP_SECONDS",1.5):
                    with self.assertRaisesRegex(ValueError,"failed to start"):
                        m.ensure_manager("wrk","wireguard",source)
                self.assertTrue((self.root/"helper-started").exists())
                self.assertTrue((self.root/"cancel-cleaned").exists())
                self.assertIsNotNone(children[0].poll())
                self.assertFalse(path.exists())
                # A fresh manager can now start; reusing it launches no child.
                (self.root/"allow-ready").touch()
                conn,meta=m.ensure_manager("wrk","wireguard",source)
                with m.ensure_manager("wrk","wireguard",source)[0]:
                    self.assertEqual(len(children),2)
                self.assertTrue(path.exists())
                (self.root/"fail").touch()
                deadline=time.monotonic()+3
                while not (self.root/"revoked").exists() and time.monotonic()<deadline:
                    time.sleep(.02)
                self.assertTrue((self.root/"revoked").exists())
                with self.assertRaises((ValueError,OSError,ConnectionError)):
                    m.connect_manager(path)
                self.assertEqual(conn.recv(1),b"")
                self.assertIsNone(children[1].poll(),"manager must await ongoing guardian teardown")
                self.assertFalse((self.root/"teardown-done").exists())
                (self.root/"release").touch()
                self.assertNotEqual(children[1].wait(timeout=6),0)
                self.assertTrue((self.root/"teardown-done").exists())
                self.assertFalse(path.exists())
            finally:
                (self.root/"fail").touch()
                (self.root/"release").touch()
                if conn is not None:
                    conn.close()
                for proc in children:
                    if proc.poll() is None:
                        proc.terminate()
                    proc.wait(timeout=8)

    def test_expected_startup_peer_and_socket_replacement(self):
        thread, exited, errors = self.start_manager()
        path,_,_=m.session_paths("wrk")
        try:
            with m.connect_manager(path)[0] as keeper:
                with self.assertRaisesRegex(ValueError,"another manager"):
                    m.connect_manager(path,expected_pid=os.getpid()+1)
                self.assertTrue(thread.is_alive())
                # A failed startup must not unlink a replacement socket.
                old=m.socket_identity(path)
                replacement=self.root/"replacement.sock"
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as other:
                    other.bind(str(replacement))
                    os.replace(replacement,path)
                    m.unlink_owned_socket(path,old)
                    self.assertTrue(path.is_socket())
                    self.assertNotEqual(m.socket_identity(path),old)
                    keeper.close()
                    thread.join(3)
                    self.assertTrue(exited.is_set())
                    self.assertTrue(path.is_socket())
                path.unlink()
        finally:
            thread.join(3)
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

    def test_stop_and_attach_in_same_selector_batch(self):
        # Drive the actual manager loop with a deterministic selector. Exercise
        # both an already-pending attach and an immediate recv on accept.
        import struct
        from types import SimpleNamespace
        def event(conn):
            return (SimpleNamespace(fileobj=conn), 1)
        def client(data):
            conn=mock.Mock()
            conn.getsockopt.return_value=struct.pack("3i",1,os.getuid(),0)
            conn.recv.side_effect=data
            return conn
        for pending_attach in (False,True):
            for stop_first in (True,False):
                with self.subTest(pending_attach=pending_attach,stop_first=stop_first):
                    control=client([b"control\n",b"stop\n"])
                    attach=client(([BlockingIOError(),b"attach\n"] if pending_attach else [b"attach\n"])+[b""])
                    final_control=client([b"control\n",b"stop\n"])
                    server=mock.Mock()
                    server.accept.side_effect=[(control,None),(attach,None),(final_control,None)]
                    selector=mock.Mock()
                    batches=[[event(server)]]
                    if pending_attach:
                        batches.append([event(server)])
                    attachment_event=event(attach if pending_attach else server)
                    stop_event=event(control)
                    batches.append([stop_event,attachment_event] if stop_first else [attachment_event,stop_event])
                    if not stop_first:
                        batches.extend([[event(attach)],[event(server)],[event(final_control)]])
                    selector.select.side_effect=batches
                    exited=[]
                    @contextlib.contextmanager
                    def fake_tunnel(*args):
                        try:
                            yield {"namespace":"fixture","profile":"wrk","kind":"wireguard"}
                        finally:
                            exited.append(True)
                    digest=m.profile_digest(self.root/"profiles"/"wireguard"/"wrk.conf")
                    with mock.patch.object(m,"tunnel_session",fake_tunnel), \
                         mock.patch.object(m.socket,"socket",return_value=server), \
                         mock.patch.object(m.selectors,"DefaultSelector",return_value=selector), \
                         mock.patch.object(m.os,"chmod"), \
                         mock.patch.object(m,"socket_identity",return_value=None):
                        self.assertEqual(m.manager_main("wrk",digest),0)
                    self.assertEqual(exited,[True])
                    if stop_first:
                        self.assertEqual(control.sendall.call_args.args[0],b'{"ok": true}\n')
                        attach.sendall.assert_not_called()
                        if pending_attach:
                            attach.close.assert_called_once()
                        else:
                            self.assertEqual(server.accept.call_count,1)
                    else:
                        self.assertIn(b"Other applications are still attached",control.sendall.call_args.args[0])
                        attach.sendall.assert_called_once()
                        self.assertIn(b'"ok": true',attach.sendall.call_args.args[0])
                        self.assertEqual(final_control.sendall.call_args.args[0],b'{"ok": true}\n')
                    server.close.assert_called_once()
                    selector.close.assert_called_once()

    def test_stop_acknowledgement_is_not_teardown_proof(self):
        for response,reason in ((b'{"ok": true}\n',None),
                                (b'{"ok": false, "error":"Other applications are still attached"}\n',"Other applications"),
                                (b"","did not acknowledge"),(b"not-json\n","Expecting value")):
            conn=mock.MagicMock()
            conn.__enter__.return_value=conn
            conn.recv.return_value=response
            with mock.patch.object(m,"connect_manager",return_value=(conn,{})), \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                if reason:
                    with self.assertRaisesRegex(ValueError,reason):
                        m.stop_shared("wrk")
                    self.assertNotIn("stop requested",err.getvalue())
                else:
                    self.assertEqual(m.stop_shared("wrk"),0)
                    self.assertEqual(err.getvalue(),"vpn-route: shared tunnel stop requested for wrk\n")
            conn.sendall.assert_called_once_with(b"stop\n")

    def test_udp_only_dns_startup_reason_is_safe(self):
        log=self.root/"startup.log"
        reason="Composite DNS policy requires TCP but the selected proxy supports UDP only; select a compatible DNS upstream"
        for prefix in ("vpn-route: Composite profile: ","vpn-route composite: unsafe DNS policy: "):
            log.write_text("private-sentinel\n"+prefix+reason+"\n")
            self.assertEqual(m.safe_startup_reason([log]),prefix.split(": ",1)[1]+reason)
            def launch(*args,**kwargs):
                kwargs["stdout"].write(("private-sentinel\n"+prefix+reason+"\n").encode())
                kwargs["stdout"].flush()
                return mock.Mock(poll=lambda:1)
            with mock.patch.object(m,"connect_manager",side_effect=FileNotFoundError), \
                 mock.patch.object(m.subprocess,"Popen",side_effect=launch), \
                 self.assertRaisesRegex(ValueError,"Composite DNS policy requires TCP") as caught:
                m.ensure_manager("wrk","wireguard",self.root/"profiles"/"wireguard"/"wrk.conf")
            self.assertNotIn("private-sentinel",str(caught.exception))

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

    def test_check_lock_wait_is_interruptible_without_starting_manager(self):
        path, lock, _ = m.session_paths("wrk")
        driver = (
            "import sys,fcntl,os\n"
            "sys.path.insert(0," + repr(str(Path(m.__file__).parent)) + ")\n"
            "import cli\n"
            "real=fcntl.flock\n"
            "def gate(fd,op):\n"
            "    print('waiting',flush=True)\n"
            "    return real(fd,op)\n"
            "fcntl.flock=gate\n"
            "def unexpected(*args,**kwargs): raise AssertionError('cancelled check launched manager')\n"
            "cli.subprocess.Popen=unexpected\n"
            "sys.exit(cli.main(['check','--shared','--no-save','wrk']))\n")
        for sig in (signal.SIGINT,signal.SIGTERM):
            with self.subTest(sig=sig), lock.open("a+b") as held:
                fcntl.flock(held,fcntl.LOCK_EX)
                child=subprocess.Popen([sys.executable,"-c",driver],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    import select
                    self.assertTrue(select.select([child.stdout],[],[],5)[0])
                    self.assertEqual(child.stdout.readline().strip(),"waiting")
                    child.send_signal(sig)
                    out,err=child.communicate(timeout=5)
                    self.assertEqual(child.returncode,128+sig,out+err)
                    self.assertIn("Check interrupted",err)
                    self.assertFalse(path.exists())
                    self.assertNotIn("FAIL wrk",err)
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.communicate()

    def test_same_digest_different_kind_rejected_before_application(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths("wrk")
        source = self.root / "profiles" / "wireguard" / "wrk.conf"
        try:
            with m.connect_manager(path)[0] as keeper:
                with self.assertRaisesRegex(ValueError,"Profile wrk changed"):
                    m.ensure_manager("wrk","amneziawg",source)
                self.assertTrue(thread.is_alive())
                with m.connect_manager(path)[0] as conn:
                    self.assertIsNotNone(conn)
                target = source.parent.parent / "amneziawg" / source.name
                target.parent.mkdir()
                source.rename(target)
                with mock.patch.dict(os.environ, {"XDG_STATE_HOME":str(self.root/"state")}), \
                     mock.patch.object(m,"run_user_application") as launch:
                    self.assertEqual(m.main(["check","--shared","wrk"]),1)
                    launch.assert_not_called()
                    m.check_modules_path()
                    from check_state import CheckStore
                    saved=CheckStore(m.profile_dir()).read("vpn")["wrk"]
                    self.assertEqual(saved["kind"],"amneziawg")
                    self.assertEqual(saved["outcome"],"FAIL")
                self.assertTrue(thread.is_alive())
            thread.join(3)
            self.assertTrue(exited.is_set())
            self.assertEqual(errors,[])
        finally:
            thread.join(3)

    def test_check_warm_attachment_cancel_preserves_other_client(self):
        thread, exited, errors = self.start_manager()
        path, _, _ = m.session_paths("wrk")
        try:
            with m.connect_manager(path)[0] as keeper:
                for sig in (signal.SIGINT,signal.SIGTERM):
                    def interrupted(*args,**kwargs):
                        signal.raise_signal(sig)
                        raise AssertionError("foreground continued")
                    with mock.patch.object(m,"run_user_application",side_effect=interrupted), \
                         contextlib.redirect_stderr(io.StringIO()) as out:
                        self.assertEqual(m.main(["check","--shared","--no-save","wrk"]),128+sig)
                    self.assertIn("Check interrupted",out.getvalue())
                    self.assertTrue(thread.is_alive())
                with self.assertRaisesRegex(ValueError,"Other applications"):
                    m.stop_shared("wrk")
            m.stop_shared("wrk")
            thread.join(3)
            self.assertTrue(exited.is_set())
            self.assertEqual(errors,[])
        finally:
            thread.join(3)

    def test_cold_manager_rejects_kind_change_before_tunnel(self):
        source=self.root/"profiles"/"wireguard"/"wrk.conf"
        with mock.patch.object(m,"tunnel_session") as tunnel, \
             self.assertRaisesRegex(ValueError,"changed during"):
            m.manager_main("wrk",m.profile_digest(source),"amneziawg")
        tunnel.assert_not_called()


if __name__ == '__main__':
    unittest.main()
