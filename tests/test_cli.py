import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock

MODULE = (Path(__file__).resolve().parents[1] / "src") / 'cli.py'
spec = importlib.util.spec_from_file_location('vpnroute', MODULE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class CLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for part in ('proxy', 'wireguard'):
            (self.root / part).mkdir()

    def fake_dns(self, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('194.55.235.96', 0))]

    def test_wireguard_pins_only_endpoint(self):
        src = self.root / 'wireguard' / 'wrk.conf'
        src.write_text('[Interface]\nAddress=10.13.0.106/24\nDNS = 10.0.0.20\n'
                       '[Peer]\nEndpoint = gateway.example:51888\nAllowedIPs=0.0.0.0/0\n')
        with mock.patch.object(m.socket, 'getaddrinfo', self.fake_dns):
            f, ip, port, network, dns = m.read_wireguard(src, self.root)
        self.assertEqual((ip, port, network, dns), ('194.55.235.96', 51888, 'udp', '10.0.0.20'))
        self.assertIn('Endpoint = 194.55.235.96:51888', f.read_text())
        self.assertIn('gateway.example', src.read_text())
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)

    def test_all_proxy_protocols_and_network_pinning(self):
        objs = [
            dict(type='vmess', uuid='fake', server='proxy.example', server_port=443),
            dict(type='vless', uuid='fake', server='proxy.example', server_port=443),
            dict(type='trojan', password='fake', server='proxy.example', server_port=443),
            dict(type='shadowsocks', method='aes-128-gcm', password='fake', server='proxy.example', server_port=443)
        ]
        with mock.patch.object(m.socket, 'getaddrinfo', self.fake_dns), \
             mock.patch.object(m.subprocess, 'run') as checked, \
             mock.patch.dict(os.environ, {'VPN_ROUTE_SINGBOX_BIN':'/bin/true'}):
            for obj in objs:
                file = self.root / 'proxy' / f'{obj["type"]}.json'
                file.write_text(json.dumps(obj))
                out, ip, port, network, dns = m.read_proxy(file, self.root)
                data = json.loads(out.read_text())
                self.assertEqual(data['outbounds'][0]['server'], '194.55.235.96')
                self.assertEqual(data['outbounds'][0]['type'], obj['type'])
                self.assertEqual(data['inbounds'][0]['auto_redirect'], True)
                self.assertEqual(network, 'both' if obj['type']=='shadowsocks' else 'tcp')
                self.assertEqual(dns, '172.19.0.2')
            self.assertEqual(checked.call_count, 4)

    def test_rejects_duplicate_names(self):
        (self.root / 'wireguard' / 'same.conf').write_text('abc')
        (self.root / 'proxy' / 'same.json').write_text('{}')
        with mock.patch.dict(os.environ, {'VPN_ROUTE_PROFILE_DIR': str(self.root)}):
            with self.assertRaisesRegex(ValueError, 'Duplicate profile'):
                m.profiles()

    def test_quoted_argv_prevents_shell_injection(self):
        cmd = ['echo', 'a b', "it's tricky", '$(touch /tmp/bad)', ';rm -rf /']
        import shlex
        self.assertEqual(shlex.split(m.encode_command(cmd)), cmd)

    def test_daemon_is_detached_and_user_command_uses_direct_namespace_entry(self):
        src = self.root / 'wireguard' / 'wrk.conf'
        src.write_text('[Interface]\nAddress=10.0.0.2/24\n[Peer]\nEndpoint = vpn.example:51888\n')
        captured = {}

        class FakeStdin:
            def close(self):
                captured['stdin_closed'] = True

        class FakeGuardian:
            pid = os.getpid()
            stdin = FakeStdin()
            def __init__(self, argv, **kwargs):
                captured['vopono'] = argv
                captured['detached'] = kwargs['start_new_session']
                conf = Path(argv[argv.index('--custom')+1])
                captured['pinned'] = conf.read_text()
                parts = __import__('shlex').split(argv[-1])
                captured['session_args'] = parts
                ready = conf.parent / 'session-ready'
                (conf.parent / 'helper-ready').touch()
                ready.touch()
                # Open FIFO read-side asynchronously, exactly as the guardian
                # does after its readiness marker is published.
                import threading
                def wait_stop():
                    with (conf.parent / 'stop.fifo').open('r') as stream:
                        captured['stop'] = stream.readline().strip()
                self.thread = threading.Thread(target=wait_stop, daemon=True)
                self.thread.start()
            def poll(self): return None
            def wait(self, timeout=None):
                self.thread.join(timeout)
                return 0
            def terminate(self): raise AssertionError('guardian should stop normally')
            def kill(self): raise AssertionError('guardian should stop normally')

        def fake_app(argv):
            captured['entry'] = argv
            env_path = Path(argv[argv.index('--enter')+2])
            env = json.loads(env_path.read_text())
            captured['env'] = env
            return 0

        with mock.patch.dict(os.environ, {
             'VPN_ROUTE_PROFILE_DIR': str(self.root),
             'VPN_ROUTE_SESSION_BIN': '/test/session',
             'VPN_ROUTE_PRIVILEGED_BIN': '/test/privileged',
             'VPN_ROUTE_VOPONO_BIN': '/test/vopono',
             'VPN_ROUTE_BWRAP_BIN': '/test/bwrap',
             'XDG_RUNTIME_DIR': str(self.root)}), \
             mock.patch.object(m.socket, 'getaddrinfo', self.fake_dns), \
             mock.patch.object(m.subprocess, 'Popen', FakeGuardian), \
             mock.patch.object(m.subprocess, 'call', fake_app):
            self.assertEqual(m.run(['--isolated', '--nss-isolate', 'wrk', '--', 'zsh', '-i']), 0)
        self.assertTrue(captured['detached'])
        self.assertEqual(captured['session_args'][-1], 'hold')
        self.assertNotIn('zsh', captured['session_args'])
        self.assertIn('194.55.235.96:51888', captured['pinned'])
        self.assertIn('zsh', captured['entry'])
        self.assertIn('--enter', captured['entry'])
        self.assertIn('/run/nscd', captured['entry'])
        self.assertIn('/var/run/nscd', captured['entry'])
        self.assertEqual(captured['stop'], 'stop')
        self.assertEqual(captured['env']['XDG_RUNTIME_DIR'], str(self.root))

    def test_no_pty_transport_even_for_shell(self):
        # A PTY relay would break ZLE job control and bracketed paste.
        src = self.root / 'wireguard' / 'other.conf'
        src.write_text('[Interface]\nAddress=10.0.0.2/24\n[Peer]\nEndpoint = vpn.example:51888\n')
        class FakeGuardian:
            pid = os.getpid()
            def __init__(self, argv, **kwargs):
                self.stdin = mock.Mock()
                config = Path(argv[argv.index('--custom')+1])
                (config.parent/'helper-ready').touch()
                (config.parent/'session-ready').touch()
                import threading
                def drain():
                    with (config.parent/'stop.fifo').open('r') as control:
                        control.read()
                self.t = threading.Thread(target=drain, daemon=True)
                self.t.start()
            def poll(self): return None
            def wait(self, timeout=None): self.t.join(timeout)
            def terminate(self): pass
            def kill(self): pass
        with mock.patch.dict(os.environ, {
             'VPN_ROUTE_PROFILE_DIR': str(self.root),
             'VPN_ROUTE_SESSION_BIN': '/test/session',
             'VPN_ROUTE_PRIVILEGED_BIN': '/test/privileged',
             'VPN_ROUTE_VOPONO_BIN': '/test/vopono',
             'VPN_ROUTE_BWRAP_BIN': '/test/bwrap',
             'XDG_RUNTIME_DIR': str(self.root)}), \
             mock.patch.object(m.socket, 'getaddrinfo', self.fake_dns), \
             mock.patch.object(m.subprocess, 'Popen', FakeGuardian), \
             mock.patch.object(m.subprocess, 'call', return_value=0):
            self.assertEqual(m.run(['--isolated', 'other', 'zsh']), 0)

    def test_bad_port_fails(self):
        for invalid in ('443', 0, 65536, None, True):
            with self.assertRaises(ValueError):
                m.valid_port(invalid)

    def test_proxy_custom_network_metadata_stripped(self):
        f = self.root / 'proxy' / 'ss.json'
        f.write_text(json.dumps({'type':'shadowsocks','server':'proxy.example','server_port':8388,
                     'method':'aes-128-gcm','password':'xyz','_vpn_route':{'endpoint_network':'udp'}}))
        with mock.patch.object(m.socket, 'getaddrinfo', self.fake_dns), \
             mock.patch.object(m.subprocess, 'run'), \
             mock.patch.dict(os.environ, {'VPN_ROUTE_SINGBOX_BIN':'/bin/true'}):
            out, ip, port, net, dns = m.read_proxy(f, self.root)
        self.assertEqual(net, 'udp')
        self.assertNotIn('_vpn_route', out.read_text())

if __name__ == '__main__':
    unittest.main()
