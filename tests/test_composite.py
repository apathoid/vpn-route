"""Composite policy compiler and launcher regressions; no root/network required."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")
spec = importlib.util.spec_from_file_location('route_cli_comp', ROOT / 'cli.py')
cli = importlib.util.module_from_spec(spec); spec.loader.exec_module(cli)

WG = '''[Interface]
PrivateKey = MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = {address}
DNS = {dns}
[Peer]
PublicKey = MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0
Endpoint = {host}:51820
PersistentKeepalive = 20
'''

class CompositeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/'wireguard').mkdir()
        (self.root/'routes').mkdir()
        (self.root/'wireguard'/'wrk.conf').write_text(WG.format(address='10.10.0.2/24', dns='10.20.0.53', host='work.example'))
        (self.root/'wireguard'/'personal.conf').write_text(WG.format(address='10.11.0.2/24', dns='1.1.1.1', host='home.example'))
        self.policy = {'version': 1, 'connections': {'work': 'wrk', 'personal': 'personal'},
                       'routing': {'default': 'personal', 'rules': [{'via': 'work', 'destinations': ['10.20.0.0/16', '172.25.0.0/16']}]},
                       'dns': {'default_servers': ['1.1.1.1'], 'rules': [{'via': 'work', 'suffixes': ['company.internal'], 'servers': ['10.20.0.53']}]}}
        self.path = self.root/'routes'/'combined.json'
        self.save()
        self.env = mock.patch.dict(os.environ, {'VPN_ROUTE_PROFILE_DIR': str(self.root)})
        self.env.start(); self.addCleanup(self.env.stop)
    def save(self):
        self.path.write_text(json.dumps(self.policy))
    def dns(self, host):
        return {'work.example':'194.55.235.96', 'home.example':'89.36.137.30'}[host]
    def prepare(self):
        return cli.composite_module().compile_policy(self.path, cli.profiles(), self.root, self.dns)
    def test_guard_blocks_corporate_fallback_to_personal_tunnel(self):
        spec = importlib.util.spec_from_file_location('priv', ROOT/'composite_privileged.py')
        privileged = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(privileged)
        script = privileged.guard_script({'work':'vrwg0', 'personal':'vrwg1'},
                     {'work': {'endpoint':'194.55.235.96','port':51888},
                      'personal': {'endpoint':'89.36.137.30','port':51820}},
                     'veth0', 'work', ['10.20.0.0/16'],
                     {'1.1.1.1':'personal','10.20.0.53':'work'})
        self.assertIn('ip daddr 10.20.0.0/16 oifname "vrwg0" accept', script)
        self.assertIn('ip daddr 10.20.0.0/16 drop', script)
        self.assertIn('oifname "vrwg0" drop', script)
        self.assertLess(script.index('ip daddr 10.20.0.0/16 drop'),
                        script.index('\n oifname "vrwg1" accept'))
        self.assertIn('ip daddr 10.20.0.53 oifname "vrwg0" accept', script)
        self.assertIn('ip daddr 10.20.0.53 drop', script)
        self.assertNotIn('oifname "veth0" accept', script)
        self.assertIn('ip daddr 89.36.137.30 udp dport 51820 accept', script)

    def test_auto_discovery_and_compilation(self):
        entries = cli.profiles()
        self.assertEqual(entries['combined'][0], 'composite')
        file, plan = self.prepare()
        self.assertEqual(plan['default'], 'personal')
        self.assertEqual(plan['split'], 'work')
        self.assertEqual(plan['routes'], ['10.20.0.0/16','172.25.0.0/16'])
        self.assertEqual(plan['connections']['work']['endpoint'], '194.55.235.96')
        self.assertIn('Endpoint = 194.55.235.96:51820', (self.root/'wg-0.conf').read_text())
        self.assertNotIn('Address', (self.root/'wg-0.conf').read_text())
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
    def test_dependency_digest_changes(self):
        a = cli.profile_digest(self.path)
        (self.root/'wireguard'/'wrk.conf').write_text(WG.format(address='10.20.0.2/24', dns='10.20.0.53', host='work.example'))
        self.assertNotEqual(a, cli.profile_digest(self.path))
    def test_reject_hook_even_when_declared_in_conf(self):
        f = self.root/'wireguard'/'wrk.conf'
        f.write_text(f.read_text()+'PostUp = touch /tmp/never-execute\n')
        with self.assertRaisesRegex(ValueError, 'hooks'):
            self.prepare()
    def test_reject_default_route_as_corporate(self):
        self.policy['routing']['rules'][0]['destinations'] = ['0.0.0.0/0']
        self.save()
        with self.assertRaisesRegex(ValueError, 'destination CIDR'):
            self.prepare()
    def test_reject_wrong_peer_allowed_ips(self):
        f = self.root/'wireguard'/'wrk.conf'
        f.write_text(f.read_text().replace('0.0.0.0/0', '172.30.0.0/16'))
        with self.assertRaisesRegex(ValueError, 'AllowedIPs'):
            self.prepare()
    def test_reject_endpoint_overlap(self):
        self.policy['routing']['rules'][0]['destinations'].append('89.36.137.0/24')
        self.save()
        with self.assertRaisesRegex(ValueError, 'endpoint overlaps'):
            self.prepare()
    def test_reject_unsafe_dns_suffix(self):
        self.policy['dns']['rules'][0]['suffixes'] = ['evil/../../etc']
        self.save()
        with self.assertRaisesRegex(ValueError, 'DNS suffix'):
            self.prepare()
    def test_reject_proxy_adapter_fail_closed(self):
        (self.root/'proxy').mkdir()
        (self.root/'proxy'/'p.json').write_text('{"type":"vless"}')
        self.policy['connections']['personal'] = 'p'; self.save()
        with self.assertRaisesRegex(ValueError, 'not yet supported'):
            self.prepare()
    def test_reject_same_dns_server_on_two_tunnels(self):
        self.policy['dns']['rules'][0]['servers'] = ['1.1.1.1']
        self.save()
        with self.assertRaisesRegex(ValueError, 'DNS server assigned to two'):
            self.prepare()

    def test_reject_overlapping_interface_networks(self):
        f = self.root/'wireguard'/'personal.conf'
        f.write_text(WG.format(address='10.10.0.3/24', dns='1.1.1.1', host='home.example'))
        with self.assertRaisesRegex(ValueError, 'overlapping WireGuard interface networks'):
            self.prepare()

    def test_reject_split_dns_outside_allowed_ips(self):
        f = self.root/'wireguard'/'wrk.conf'
        f.write_text(f.read_text().replace('0.0.0.0/0', '10.20.0.0/24'))
        self.policy['routing']['rules'][0]['destinations'] = ['10.20.0.0/24']
        self.policy['dns']['rules'][0]['servers'] = ['10.21.0.53']
        self.save()
        with self.assertRaisesRegex(ValueError, 'split DNS server not covered'):
            self.prepare()

    def test_composite_session_uses_provider_none_and_local_dns(self):
        captured = {}
        class FakeGuardian:
            pid = os.getpid()
            def __init__(self, argv, **kwargs):
                captured['vopono'] = argv
                self.stdin = mock.Mock()
                args = __import__('shlex').split(argv[-1])
                self.work = Path(args[2]).parent
                captured['args'] = args
                (self.work/'helper-ready').touch()
                (self.work/'session-ready').touch()
                import threading
                def listen():
                    with (self.work/'stop.fifo').open() as stream:
                        captured['stop'] = stream.readline()
                self.thread = threading.Thread(target=listen, daemon=True)
                self.thread.start()
            def poll(self): return None
            def wait(self, timeout=None):
                self.thread.join(timeout); return 0
            def terminate(self): self.thread.join(1)
            def kill(self): self.thread.join(1)
        import contextlib
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {
              'XDG_RUNTIME_DIR': tmp,
              'VPN_ROUTE_SESSION_BIN': '/test/session',
              'VPN_ROUTE_VOPONO_BIN': '/test/vopono'}), \
             mock.patch.object(cli, 'resolve_ipv4', self.dns), \
             mock.patch.object(cli.subprocess, 'Popen', FakeGuardian):
            with cli.tunnel_session('combined', 'composite', self.path, os.getpid()) as meta:
                self.assertEqual(meta['kind'], 'composite')
                self.assertIn('work=194.55.235.96:51820', meta['endpoint_summary'])
        argv = captured['vopono']
        self.assertIn('None', argv)
        self.assertIn('127.0.0.1', argv)
        self.assertNotIn('--custom', argv)
        self.assertEqual(captured['args'][1], 'composite')
        self.assertEqual(captured['stop'], 'stop\n')

    def test_status_shows_both_composite_endpoints(self):
        record = dict(profile='combined', kind='composite', mode='isolated', protocol='composite',
                      namespace='vo_vraabbcc-u1000', ip='none', port=1,
                      endpoint_summary='work=194.55.235.96:51820, personal=89.36.137.30:51820')
        import contextlib, io
        with mock.patch.object(cli, 'shared_status', return_value=[]), \
             mock.patch.object(cli, 'isolated_status', return_value=[record]), \
             contextlib.redirect_stdout(io.StringIO()) as stdout:
            cli.show_status()
        self.assertIn('personal=89.36.137.30:51820', stdout.getvalue())
        self.assertNotIn('none:1', stdout.getvalue())

    def test_status_and_completion_include_composite(self):
        self.assertIn('combined', cli.profiles())
        self.assertIn(('word', 'combined', 'Composite VPN'), cli.completion_suggestions(['run']))

if __name__ == '__main__': unittest.main()

