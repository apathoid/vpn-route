"""Live shared/isolated status and stale-entry regression tests."""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")
spec = importlib.util.spec_from_file_location('vpnroute_status', ROOT / 'cli.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class StatusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profiles = self.root / 'profiles'
        (self.profiles / 'wireguard').mkdir(parents=True)
        (self.profiles / 'proxy' / 'xeovo').mkdir(parents=True)
        (self.profiles / 'wireguard' / 'wrk.conf').write_text('test')
        (self.profiles / 'proxy' / 'xeovo' / 'de.json').write_text('{}')
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir(mode=0o700)
        patch = mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(self.runtime),
                                            'VPN_ROUTE_PROFILE_DIR': str(self.profiles)})
        patch.start()
        self.addCleanup(patch.stop)
        self.metadata = dict(namespace='vo_vraabbcc-u1000', profile='xeovo/de',
                             kind='proxy', ip='198.51.100.42', port=443,
                             network='tcp')

    def test_isolated_record_lives_exactly_as_long_as_app(self):
        seen = []
        @contextlib.contextmanager
        def fake_tunnel(*args):
            yield dict(self.metadata)
        def app(namespace, argv):
            with mock.patch.object(m, 'namespace_exists', return_value=True), \
                 mock.patch.object(m, 'shared_status', return_value=[]), \
                 contextlib.redirect_stdout(io.StringIO()) as text:
                self.assertEqual(m.show_status(), 0)
                seen.append(text.getvalue())
                self.assertIn('xeovo/de', text.getvalue())
                self.assertIn('isolated', text.getvalue())
            return 42
        with mock.patch.object(m, 'tunnel_session', fake_tunnel), \
             mock.patch.object(m, 'run_user_application', side_effect=app):
            self.assertEqual(m.run(['--isolated', 'xeovo', 'de', '--', 'zsh']), 42)
        self.assertEqual(len(seen), 1)
        self.assertFalse(list(m.isolated_registry_dir().glob('*.json')))

    def test_isolated_guardian_failure_invalidates_status_without_killing_app(self):
        marker = self.root/"session-ready"
        marker.touch()
        guardian = subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"])
        metadata = dict(self.metadata,guardian_pid=guardian.pid,
                        guardian_start_ticks=m.process_identity(guardian.pid),
                        guardian_ready=str(marker))
        @contextlib.contextmanager
        def tunnel(*args):
            yield metadata
        def app(namespace,argv):
            with mock.patch.object(m,"namespace_exists",return_value=True):
                self.assertEqual(len(m.isolated_status()),1)
                guardian.terminate()
                guardian.wait(timeout=3)
                self.assertEqual(m.isolated_status(),[])
            # Preserve the application's normal exit semantics.
            return 42
        try:
            with mock.patch.object(m,"tunnel_session",tunnel), \
                 mock.patch.object(m,"run_user_application",side_effect=app), \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(m.run(["--isolated","xeovo/de","--","zsh"]),42)
            self.assertIn("guardian exited unexpectedly",err.getvalue())
            self.assertFalse(list(m.isolated_registry_dir().glob("*.json")))
        finally:
            if guardian.poll() is None:
                guardian.kill()
                guardian.wait()

    def test_helper_revocation_invalidates_isolated_status_while_guardian_alive(self):
        marker = self.root/"session-ready"
        helper = self.root/"helper-ready"
        marker.touch(); helper.touch()
        metadata = dict(self.metadata,guardian_pid=os.getpid(),
                        guardian_start_ticks=m.process_identity(os.getpid()),
                        guardian_ready=str(marker),guardian_helper_ready=str(helper))
        with m.isolated_registration(metadata), mock.patch.object(m,"namespace_exists",return_value=True):
            self.assertEqual(len(m.isolated_status()),1)
            helper.unlink()
            self.assertEqual(m.isolated_status(),[])
            self.assertTrue(marker.exists())

    def test_status_shows_shared_and_multiple_isolated_sessions(self):
        additional = dict(self.metadata, namespace='vo_vr112233-u1000',
                          ip='198.51.100.7')
        shared = dict(self.metadata, profile='wrk', namespace='vo_vr334455-u1000',
                      kind='wireguard', mode='shared', ip='194.55.235.96', port=51888)
        with m.isolated_registration(self.metadata), m.isolated_registration(additional), \
             mock.patch.object(m, 'namespace_exists', return_value=True), \
             mock.patch.object(m, 'shared_status', return_value=[shared]):
            for args, expected, absent in [([], ['wrk', 'xeovo/de', 'shared', 'isolated'], []),
                                           (['--shared'], ['wrk', 'shared'], ['isolated', 'xeovo/de']),
                                           (['--isolated'], ['xeovo/de', 'isolated'], ['wrk', 'shared'])]:
                with self.subTest(args=args), contextlib.redirect_stdout(io.StringIO()) as text:
                    self.assertEqual(m.main(['status', *args]), 0)
                    output = text.getvalue()
                    for label in expected:
                        self.assertIn(label, output)
                    for label in absent:
                        self.assertNotIn(label, output)
                    self.assertIn('PROFILE', output)
            with contextlib.redirect_stdout(io.StringIO()) as text:
                m.main(['status', '--isolated'])
            self.assertEqual(text.getvalue().count('xeovo/de'), 2)

    def test_pid_reuse_and_gone_namespace_invalidate_registry(self):
        with m.isolated_registration(self.metadata):
            record = next(m.isolated_registry_dir().glob('*.json'))
            good = json.loads(record.read_text())
            self.assertEqual(good['start_ticks'], m.process_identity(os.getpid()))
            with mock.patch.object(m, 'namespace_exists', return_value=True), \
                 mock.patch.object(m, 'process_identity', return_value=good['start_ticks'] + 1):
                self.assertEqual(m.isolated_status(), [])
            self.assertFalse(record.exists(), 'stale PID-reuse record should be removed')
        with m.isolated_registration(self.metadata):
            record = next(m.isolated_registry_dir().glob('*.json'))
            with mock.patch.object(m, 'namespace_exists', return_value=False):
                self.assertEqual(m.isolated_status(), [])
            self.assertFalse(record.exists(), 'dead namespace record should be removed')

    def test_corrupted_registry_is_ignored_without_network_operations(self):
        directory = m.isolated_registry_dir()
        bad = directory / 'vo_vraabbcc-u1000.json'
        bad.write_text('{invalid json')
        with mock.patch.object(m.subprocess, 'call', side_effect=AssertionError('sudo')), \
             mock.patch.object(m, 'resolve_ipv4', side_effect=AssertionError('dns')):
            self.assertEqual(m.isolated_status(), [])
        self.assertFalse(bad.exists())

    def test_status_cli_help_and_completion_filters(self):
        with contextlib.redirect_stdout(io.StringIO()) as text:
            m.main(['status', '--help'])
        self.assertIn('--shared', text.getvalue())
        self.assertIn('--isolated', text.getvalue())
        entries = [v for _, v, _ in m.completion_suggestions(['status'])]
        self.assertIn('--shared', entries)
        self.assertIn('--isolated', entries)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                m.main(['status', '--shared', '--isolated'])

    def test_no_cross_profile_root_status_leak(self):
        with m.isolated_registration(self.metadata), \
             mock.patch.object(m, 'namespace_exists', return_value=True):
            alternative = self.root / 'other'
            alternative.mkdir()
            with mock.patch.dict(os.environ, {'VPN_ROUTE_PROFILE_DIR': str(alternative)}):
                self.assertEqual(m.isolated_status(), [])
            self.assertEqual(len(m.isolated_status()), 1)


if __name__ == '__main__':
    unittest.main()
