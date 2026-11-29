"""Composite DoH backend, validation, wiring and loopback protocol tests."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

cli = load('test_doh_cli', 'cli.py')
contract = load('test_doh_contract', 'composite_dns_contract.py')
priv = load('test_doh_priv', 'composite_privileged.py')
forwarder = load('test_doh_forwarder', 'composite_doh_forwarder.py')

DOH = {'transport': 'doh', 'url': 'https://cloudflare-dns.com/dns-query',
       'bootstrap_ip': '1.1.1.1'}
CORP = {'endpoint': '192.0.2.10', 'allowed': ['10.0.0.0/8']}
PERSONAL = {'endpoint': '198.51.100.22', 'allowed': ['0.0.0.0/0']}
CONNECTIONS = {'work': CORP, 'personal': PERSONAL}
QUERY = bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001')
RESPONSE = QUERY[:2] + bytes.fromhex('81800001000100000000') + QUERY[12:] + bytes.fromhex('c00c000100010000003c000401020304')


class ContractTests(unittest.TestCase):
    def make_policy(self, default=None):
        return default or {
            'default_servers': [dict(DOH)],
            'rules': [{'via': 'work', 'suffixes': ['company.example'],
                       'servers': ['10.20.0.53']}],
        }

    def test_doh_compiles_with_literal_bootstrap_and_split_plaintext(self):
        normalized, paths = contract.normalize_policy(
            self.make_policy(), CONNECTIONS, 'personal', 'work', ['10.20.0.0/16'])
        self.assertEqual(paths, {'1.1.1.1': 'personal', '10.20.0.53': 'work'})
        self.assertEqual(normalized['default_servers'], [DOH])
        self.assertEqual(normalized['rules'][0]['servers'], ['10.20.0.53'])

    def test_no_dns_name_resolution_required_for_doh(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for dirname in ('wireguard', 'routes'):
                (root / dirname).mkdir()
            config = ('[Interface]\nPrivateKey = dummy\nAddress = {address}\n'
                      '[Peer]\nPublicKey = dummy\nEndpoint = {endpoint}:51820\n'
                      'AllowedIPs = {allowed}\n')
            (root / 'wireguard' / 'work.conf').write_text(config.format(
                address='10.10.0.2/32', endpoint='work.example', allowed='10.0.0.0/8'))
            (root / 'wireguard' / 'personal.conf').write_text(config.format(
                address='10.11.0.2/32', endpoint='personal.example', allowed='0.0.0.0/0'))
            policy = {
                'version': 1,
                'connections': {'work': 'work', 'personal': 'personal'},
                'routing': {'default': 'personal', 'rules': [
                    {'via': 'work', 'destinations': ['10.20.0.0/16']}]},
                'dns': self.make_policy(),
            }
            f = root / 'routes' / 'combo.json'
            f.write_text(json.dumps(policy))
            def resolver(name):
                self.assertIn(name, ('work.example','personal.example'),
                              'DoH URL hostname must never be resolved via host DNS')
                return {'work.example':'192.0.2.10', 'personal.example':'198.51.100.22'}[name]
            with mock.patch.dict(os.environ, {'VPN_ROUTE_PROFILE_DIR': str(root)}):
                _, compiled = cli.composite_module().compile_policy(
                    f, cli.profiles(), root, resolver)
            self.assertEqual(compiled['dns']['default_servers'][0], DOH)
            self.assertEqual(compiled['dns']['rules'][0]['servers'], ['10.20.0.53'])
            self.assertEqual(compiled['version'], 1)

    def test_root_contract_rejects_url_and_bootstrap_tampering(self):
        bad = [
            dict(DOH, url='http://cloudflare-dns.com/dns-query'),
            dict(DOH, url='https://cloudflare-dns.com/dns-query?name=secret'),
            dict(DOH, url='https://user:pass@cloudflare-dns.com/dns-query'),
            dict(DOH, url='https://cloudflare-dns.com:8443/dns-query'),
            dict(DOH, url='https://cloudflare-dns.com/%0a\r/dns-query'),
            dict(DOH, bootstrap_ip='127.0.0.1'),
            dict(DOH, bootstrap_ip='::1'),
            dict(DOH, bootstrap_ip='192.0.2.1\nInjected'),
            dict(DOH, transport='plaintext'),
            {**DOH, 'insecure_skip_verify':True},
        ]
        for candidate in bad:
            with self.subTest(candidate=candidate):
                policy = self.make_policy()
                policy['default_servers'] = [candidate]
                with self.assertRaises(ValueError):
                    contract.normalize_policy(policy, CONNECTIONS,
                                              'personal', 'work', ['10.20.0.0/16'])

    def test_no_implicit_plaintext_fallback_or_cross_tunnel_bootstrap(self):
        policy = self.make_policy()
        policy['default_servers'].append('8.8.8.8')
        with self.assertRaisesRegex(ValueError, 'mixed plaintext/DoH'):
            contract.normalize_policy(policy, CONNECTIONS, 'personal', 'work', [])
        policy['default_servers'] = [DOH]
        policy['rules'][0]['servers'] = [dict(DOH)]
        with self.assertRaisesRegex(ValueError, 'two different tunnels'):
            contract.normalize_policy(policy, CONNECTIONS, 'personal', 'work', [])

    def test_split_doh_enforces_peer_allowedips(self):
        policy = self.make_policy()
        policy['rules'][0]['servers'] = [dict(DOH, bootstrap_ip='9.9.9.9')]
        with self.assertRaisesRegex(ValueError, 'split DNS server not covered'):
            contract.normalize_policy(policy, CONNECTIONS, 'personal', 'work', [])

    def test_dnsmasq_forwards_to_local_doh_only(self):
        policy = self.make_policy()
        portmap = {priv.doh_key(DOH): 31337}
        args = priv.dnsmasq_arguments('/dnsmasq', policy, portmap)
        self.assertIn('--server=127.0.0.1#31337', args)
        self.assertIn('--server=/company.example/10.20.0.53', args)
        self.assertNotIn('--server=1.1.1.1', args)
        self.assertIn('--no-resolv', args)
        self.assertIn('--conf-file=/dev/null', args)
        self.assertEqual([x for x in args if x.startswith('--server=')],
                         ['--server=127.0.0.1#31337',
                          '--server=/company.example/10.20.0.53'])
        # Named DoH groups also get the right local target.
        policy['rules'][0]['servers'] = [dict(DOH, bootstrap_ip='10.20.0.53')]
        args = priv.dnsmasq_arguments('/dnsmasq', policy,
                    {priv.doh_key(DOH):31337, priv.doh_key(policy['rules'][0]['servers'][0]):31338})
        self.assertIn('--server=/company.example/127.0.0.1#31338', args)

    def test_guard_routes_pinned_doh_ip_not_namespace_wan(self):
        script = priv.guard_script({'work': 'vrwg0', 'personal': 'vrpx1'},
             {'work': {'endpoint':'192.0.2.10','port':51820},
              'personal': {'endpoint':'198.51.100.22','port':443, 'network':'tcp', 'kind':'proxy'}},
             'wan0','work',['10.20.0.0/16'], {'1.1.1.1':'personal', '10.20.0.53':'work'})
        self.assertIn('ip daddr 1.1.1.1 oifname "vrpx1" accept',script)
        self.assertIn('ip daddr 1.1.1.1 drop',script)
        self.assertNotIn('oifname "wan0" accept',script)


class ForwarderTests(unittest.TestCase):
    def test_doh_connection_is_pinned_and_tls_name_verified(self):
        fake_socket = mock.Mock()
        fake_tls = mock.Mock()
        fake_context = mock.Mock()
        fake_context.wrap_socket.return_value = fake_tls
        fake_response = mock.Mock()
        fake_response.status = 200
        fake_response.getheader.return_value = 'application/dns-message'
        fake_response.read.return_value = b'\x00\x00' + RESPONSE[2:]
        with mock.patch.object(forwarder.socket, 'socket', return_value=fake_socket) as created, \
             mock.patch.object(forwarder.ssl, 'create_default_context', return_value=fake_context) as context, \
             mock.patch.object(forwarder.http.client, 'HTTPResponse', return_value=fake_response):
            reply = forwarder.exchange(QUERY, DOH, ca_file='/test/ca.pem')
        self.assertEqual(reply, RESPONSE)
        created.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        fake_socket.connect.assert_called_once_with(('1.1.1.1', 443))
        fake_context.wrap_socket.assert_called_once_with(fake_socket, server_hostname='cloudflare-dns.com')
        context.assert_called_once_with(cafile='/test/ca.pem')
        sent = fake_tls.sendall.call_args[0][0]
        self.assertIn(b'POST /dns-query HTTP/1.1\r\n',sent)
        self.assertIn(b'Host: cloudflare-dns.com\r\n',sent)
        self.assertIn(b'Content-Type: application/dns-message\r\n',sent)
        self.assertTrue(sent.endswith(b'\x00\x00' + QUERY[2:]))

    def test_reject_unrelated_or_wrong_media_type_response(self):
        fake_socket = mock.Mock()
        fake_tls = mock.Mock()
        fake_context = mock.Mock()
        fake_context.wrap_socket.return_value = fake_tls
        fake_response = mock.Mock(status=200)
        fake_response.getheader.return_value = 'application/dns-message'
        fake_response.read.return_value = b'\x99\x99'+RESPONSE[2:]
        with mock.patch.object(forwarder.socket, 'socket', return_value=fake_socket), \
             mock.patch.object(forwarder.ssl, 'create_default_context', return_value=fake_context), \
             mock.patch.object(forwarder.http.client, 'HTTPResponse', return_value=fake_response):
            with self.assertRaisesRegex(ValueError, 'invalid DoH DNS wire response'):
                forwarder.exchange(QUERY,DOH)
            fake_response.read.return_value = RESPONSE
            fake_response.getheader.return_value = 'text/html'
            with self.assertRaisesRegex(ValueError, 'unexpected DoH content type'):
                forwarder.exchange(QUERY,DOH)

    def test_udp_and_tcp_loopback_forward_to_doh(self):
        ready = threading.Event()
        stop = threading.Event()
        assigned = []
        task_error = []
        def runner():
            try:
                forwarder.serve(DOH, ready=lambda p: (assigned.append(p), ready.set()),
                                stop=stop.is_set)
            except Exception as exc:
                task_error.append(exc)
                ready.set()
        with mock.patch.object(forwarder,'exchange', return_value=RESPONSE) as exchanged:
            thread = threading.Thread(target=runner, daemon=True)
            thread.start()
            try:
                self.assertTrue(ready.wait(3))
                self.assertFalse(task_error)
                port=assigned[0]
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(2)
                    udp.sendto(QUERY, ('127.0.0.1', port))
                    payload, _ = udp.recvfrom(4096)
                self.assertEqual(payload, RESPONSE)
                with socket.create_connection(('127.0.0.1', port), timeout=2) as tcp:
                    tcp.settimeout(2)
                    tcp.sendall(struct.pack('!H',len(QUERY))+QUERY)
                    header = tcp.recv(2)
                    response_len = struct.unpack('!H', header)[0]
                    response = bytearray()
                    while len(response) < response_len:
                        response.extend(tcp.recv(response_len - len(response)))
                self.assertEqual(bytes(response), RESPONSE)
                self.assertEqual(exchanged.call_count, 2)
            finally:
                stop.set()
                thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertFalse(task_error)

    def test_fail_closed_dns_servfail(self):
        result = forwarder.servfail(QUERY)
        self.assertEqual(result[:2],QUERY[:2])
        self.assertEqual(result[2:4],b'\x81\x82')
        self.assertTrue(result.endswith(QUERY[12:]))
        self.assertEqual(result[4:6],b'\x00\x01')

    def test_unprivileged_process_and_strict_environment(self):
        class DummyProc:
            poll=lambda self: None
            terminate=lambda self: None
            wait=lambda self,timeout=None: 0
            stdout=mock.Mock()
        proc = DummyProc()
        proc.stdout.readline.return_value=b'READY 35672\n'
        with mock.patch.dict(os.environ,{'VPN_ROUTE_PYTHON':'/python',
                   'VPN_ROUTE_DOH_FORWARDER':'/forwarder.py',
                   'VPN_ROUTE_DOH_CA_FILE':'/ca.pem','SUDO_UID':'1000'}), \
             mock.patch.object(priv.subprocess,'Popen', return_value=proc) as called, \
             mock.patch.object(priv.select,'select',return_value=([proc.stdout],[],[])):
            p,port=priv.start_doh_forwarder(DOH)
        self.assertIs(p,proc)
        self.assertEqual(port,35672)
        self.assertEqual(called.call_args.kwargs['user'],65534)
        self.assertEqual(called.call_args.kwargs['group'],65534)
        self.assertEqual(called.call_args.kwargs['extra_groups'],())
        self.assertNotIn('SUDO_UID',called.call_args.kwargs['env'])
        self.assertEqual(called.call_args.kwargs['env']['VPN_ROUTE_DOH_CA_FILE'],'/ca.pem')


if __name__ == '__main__':
    unittest.main()
