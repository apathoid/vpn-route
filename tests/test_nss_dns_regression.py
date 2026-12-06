"""Regression: standalone DNS must not be shadowed by composite NSS isolation."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")
spec = importlib.util.spec_from_file_location('vpn_route_nss', ROOT / 'cli.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class ResolverIsolationRegression(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {'VPN_ROUTE_BWRAP_BIN': '/nix/store/bwrap/bin/bwrap'})
        self.env.start()
        self.addCleanup(self.env.stop)

    @staticmethod
    def pretend_resolved_directory(self_path):
        return str(self_path) == '/run/systemd/resolve'

    def test_standalone_wrk_preserves_pre_routing_bwrap(self):
        # Even when host systemd-resolved is present, use the exact NSS wrapper
        # shipped by the working universal-status version (not the route update).
        with mock.patch.object(Path, 'is_dir', self.pretend_resolved_directory):
            app = cli.app_command(['curl', 'https://example.test'], True,
                                  composite=False)
        self.assertEqual(app, ['/nix/store/bwrap/bin/bwrap', '--dev-bind', '/', '/',
                               '--tmpfs', '/run/nscd', '--tmpfs', '/var/run/nscd',
                               '--', 'curl', 'https://example.test'])
        self.assertNotIn('/run/systemd/resolve', app)

    def test_other_explicit_nss_isolate_also_preserves_resolver(self):
        with mock.patch.object(Path, 'is_dir', self.pretend_resolved_directory):
            app = cli.app_command(['bash'], True)
        self.assertNotIn('/run/systemd/resolve', app)

    def test_composite_resolver_symlink_inside_masked_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            private = Path(tmp) / 'composite-resolv.conf'
            private.write_text('nameserver 127.0.0.1\n', encoding='utf-8')
            with mock.patch.dict(os.environ, {'VPN_ROUTE_COMPOSITE_RESOLV_CONF': str(private)}), \
                 mock.patch.object(Path, 'is_dir', self.pretend_resolved_directory), \
                 mock.patch.object(Path, 'resolve', return_value=Path('/run/systemd/resolve/stub-resolv.conf')):
                app = cli.app_command(['curl', 'https://internal.example'], True,
                                      composite=True)
        self.assertEqual(app[-3:], ['--', 'curl', 'https://internal.example'])
        self.assertEqual(app[app.index('/run/systemd/resolve') - 1], '--tmpfs')
        self.assertEqual(app[app.index('--ro-bind') + 1], str(private))
        self.assertEqual(app[app.index('--ro-bind') + 2],
                         '/run/systemd/resolve/stub-resolv.conf')

    def test_composite_resolver_outside_masked_directory(self):
        with mock.patch.object(Path, 'is_dir', self.pretend_resolved_directory), \
             mock.patch.object(Path, 'resolve', return_value=Path('/run/resolvconf/resolv.conf')):
            app = cli.app_command(['bash'], True, composite=True)
        self.assertIn('/run/systemd/resolve', app)
        self.assertNotIn('--ro-bind', app)

    def test_missing_composite_resolver_fails_closed(self):
        with mock.patch.dict(os.environ, {'VPN_ROUTE_COMPOSITE_RESOLV_CONF': '/missing/file'}), \
             mock.patch.object(Path, 'is_dir', self.pretend_resolved_directory), \
             mock.patch.object(Path, 'resolve', return_value=Path('/run/systemd/resolve/stub-resolv.conf')):
            with self.assertRaisesRegex(ValueError, 'Missing private composite resolver'):
                cli.app_command(['bash'], True, composite=True)

    def test_explicit_disable_of_nss_isolation_keeps_direct_exec(self):
        self.assertEqual(cli.app_command(['curl', '--version'], False, composite=True),
                         ['curl', '--version'])

    def test_flags_and_kind_defaults_do_not_depend_on_profile_name(self):
        for kind in ('wireguard', 'amneziawg', 'proxy'):
            self.assertFalse(cli.nss_default(kind, None))
            self.assertTrue(cli.nss_default(kind, True))
            self.assertFalse(cli.nss_default(kind, False))
        self.assertTrue(cli.nss_default('composite', None))
        self.assertTrue(cli.nss_default('composite', True))
        self.assertFalse(cli.nss_default('composite', False))
        class Conn:
            def recv(self, *args): raise BlockingIOError
            def close(self): pass
        with mock.patch.object(cli, 'profiles', return_value={
                    'wrk': ('wireguard', Path('/test/wrk.conf')),
                    'combined': ('composite', Path('/test/combined.json'))}), \
             mock.patch.object(cli, 'capture_profile', side_effect=lambda kind, src, entries: src), \
             mock.patch.object(cli, 'ensure_manager', return_value=(Conn(), {'namespace': 'vo_vrabc123-u1000'})), \
             mock.patch.object(cli, 'app_command', side_effect=lambda app, nss, **kw: [nss, kw['composite'], *app]) as wrapper, \
             mock.patch.object(cli, 'run_user_application', return_value=0):
            self.assertEqual(cli.run(['wrk', '--', 'echo']), 0)
            self.assertEqual(cli.run(['--nss-isolate', 'wrk', '--', 'echo']), 0)
            self.assertEqual(cli.run(['combined', '--', 'echo']), 0)
            self.assertEqual(cli.run(['--no-nss-isolate', 'combined', '--', 'echo']), 0)
            self.assertEqual([call.args for call in wrapper.call_args_list],
                             [(['echo'], False), (['echo'], True), (['echo'], True), (['echo'], False)])
            self.assertEqual([call.kwargs for call in wrapper.call_args_list],
                             [{'composite': False}, {'composite': False},
                              {'composite': True}, {'composite': True}])


if __name__ == '__main__':
    unittest.main()
