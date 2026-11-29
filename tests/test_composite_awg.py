"""WG/AWG composition and large CIDR policies, with simulated adapters."""
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")

def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

cli = load('vr_cli_awg_composite', 'cli.py')
compiler = load('vr_composite_awg', 'composite.py')
priv = load('vr_composite_priv_awg', 'composite_privileged.py')

WG = '''[Interface]
PrivateKey = fakeprivate
Address = {address}
DNS = {dns}
[Peer]
PublicKey = fakepublic
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint}:51820
'''
AWG = '''[Interface]
PrivateKey = fakeprivate
Address = {address}, fd64:ee::2/128
DNS = {dns}
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 1000
S1 = 15
S2 = 15
H1 = 123456
H2 = 234567
H3 = 345678
H4 = 456789
[Peer]
PublicKey = fakepublic
AllowedIPs = {allowed}
Endpoint = {endpoint}:51820
'''


class CompositionAmneziaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/'wireguard').mkdir()
        (self.root/'amneziawg').mkdir()
        (self.root/'routes').mkdir()
        (self.root/'wireguard'/'work.conf').write_text(WG.format(address='10.9.1.2/24', dns='10.20.0.53', endpoint='work.example'))
        (self.root/'amneziawg'/'personal.conf').write_text(AWG.format(address='10.8.1.2/24', dns='1.1.1.1', allowed='0.0.0.0/0, ::/0', endpoint='personal.example'))
        self.plan = {'version': 1, 'connections': {'work': 'work', 'personal': 'personal'},
                     'routing': {'default': 'personal', 'rules': [{'via': 'work', 'destinations': ['10.20.0.0/16']}]},
                     'dns': {'default_servers': ['1.1.1.1'], 'rules': [{'via': 'work', 'suffixes': ['internal.example'], 'servers': ['10.20.0.53']}]}}
        self.path = self.root/'routes'/'combo.json'
        self.env = mock.patch.dict(os.environ, {'VPN_ROUTE_PROFILE_DIR': str(self.root)})
        self.env.start(); self.addCleanup(self.env.stop)
        self.save()

    def save(self):
        self.path.write_text(json.dumps(self.plan))

    def dns(self, host):
        return {'work.example':'194.55.235.96','personal.example':'89.36.137.30'}[host]

    def compile(self):
        def awg_adapter(src, target, resolver):
            return cli.read_amneziawg(src, target.parent, resolver=resolver,
                                     require_full_tunnel=False,
                                     config_name=target.name,
                                     metadata_name=target.stem+'.meta.json',
                                     details=True)
        return compiler.compile_policy(self.path, cli.profiles(), self.root,
                                       self.dns, adapters={'amneziawg':awg_adapter})

    def test_awg_default_and_wg_split(self):
        path, compiled = self.compile()
        self.assertEqual(compiled['connections']['personal']['kind'], 'amneziawg')
        self.assertEqual(compiled['connections']['work']['kind'], 'wireguard')
        self.assertEqual(compiled['connections']['personal']['endpoint'], '89.36.137.30')
        self.assertIn('Jc = 4', (self.root/'wg-1.conf').read_text())
        self.assertIn('Endpoint = 89.36.137.30:51820', (self.root/'wg-1.conf').read_text())
        self.assertNotIn('Address =', (self.root/'wg-1.conf').read_text())
        self.assertNotIn('PostUp', (self.root/'wg-1.conf').read_text())
        self.assertEqual(compiled['connections']['personal']['addresses'], ['10.8.1.2/24'])
        self.assertEqual(compiled['connections']['personal']['allowed'], ['0.0.0.0/0'])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_awg_split_with_partial_allowedips_and_default_wg(self):
        self.plan['routing']['default'] = 'work'
        self.plan['routing']['rules'][0]['via'] = 'personal'
        self.plan['routing']['rules'][0]['destinations'] = ['172.30.0.0/16']
        self.plan['dns']['default_servers'] = ['10.20.0.53']
        self.plan['dns']['rules'] = [{'via':'personal','suffixes':['inside.example'],'servers':['172.30.0.53']}]
        awg = self.root/'amneziawg'/'personal.conf'
        awg.write_text(AWG.format(address='10.8.1.2/24', dns='172.30.0.53', allowed='172.30.0.0/16', endpoint='personal.example'))
        self.save()
        _, result = self.compile()
        self.assertEqual(result['connections']['personal']['allowed'], ['172.30.0.0/16'])
        with self.assertRaisesRegex(ValueError, 'full-tunnel'):
            cli.read_amneziawg(awg, self.root, resolver=self.dns)

    def test_two_awg_profiles_have_distinct_config_names(self):
        (self.root/'amneziawg'/'work-awg.conf').write_text(AWG.format(address='10.9.1.2/24', dns='10.20.0.53',allowed='0.0.0.0/0',endpoint='work.example'))
        self.plan['connections']['work'] = 'work-awg'
        self.save()
        _, result = self.compile()
        self.assertEqual([entry['kind'] for entry in result['connections'].values()], ['amneziawg', 'amneziawg'])
        self.assertNotEqual(result['connections']['work']['config'], result['connections']['personal']['config'])
        self.assertTrue((self.root/'wg-0.meta.json').exists())
        self.assertTrue((self.root/'wg-1.meta.json').exists())

    def test_awg_hooks_are_rejected(self):
        awg = self.root/'amneziawg'/'personal.conf'
        awg.write_text(awg.read_text()+'PostUp = touch /tmp/unsafe\n')
        with self.assertRaisesRegex(ValueError, 'hooks/scripts'):
            self.compile()

    def test_large_destinations_and_cidr_collapse(self):
        # 300 separate /32s do not collapse, and generate an nft interval set.
        destinations = [f'10.{i//256}.{i%256}.1' for i in range(300)]
        self.plan['routing']['rules'][0]['destinations'] = destinations + ['10.20.0.0/16', '10.20.0.1']
        self.save()
        _, result = self.compile()
        self.assertGreater(len(result['routes']), 128)
        self.assertEqual(len(set(result['routes'])), len(result['routes']))
        self.assertIn('10.20.0.0/16', result['routes'])
        script = priv.guard_script({'work':'vrwg0','personal':'vragabc1231'},result['connections'],
                                   'veth0', 'work', result['routes'], {'1.1.1.1':'personal'})
        self.assertIn('set split_dst { type ipv4_addr; flags interval;', script)
        self.assertIn('ip daddr @split_dst oifname "vrwg0" accept', script)
        self.assertIn('ip daddr @split_dst drop', script)
        self.assertIn('oifname "vrwg0" drop', script)
        self.assertLess(script.index('ip daddr @split_dst drop'), script.index('\n oifname "vragabc1231" accept'))

    def test_input_limit_is_consistent_and_fails_before_privileges(self):
        self.plan['routing']['rules'][0]['destinations'] = [f'10.{i//256}.{i%256}.1' for i in range(4096)]
        self.save()
        _, result = self.compile()
        self.assertEqual(len(result['routes']), 4096)
        self.assertLess((self.root/'composite.json').stat().st_size, 1024*1024)
        self.plan['routing']['rules'][0]['destinations'].append('10.16.0.1')
        self.save()
        with self.assertRaisesRegex(ValueError, 'destination list'):
            self.compile()

    def test_default_must_cover_internet_on_awg(self):
        awg = self.root/'amneziawg'/'personal.conf'
        awg.write_text(AWG.format(address='10.8.1.2/24',dns='1.1.1.1',allowed='10.20.0.0/16',endpoint='personal.example'))
        with self.assertRaisesRegex(ValueError, 'default connection must have AllowedIPs'):
            self.compile()


class AdapterExecutionTests(unittest.TestCase):
    def peer(self, kind):
        return {'kind':kind,'endpoint':'89.36.137.30','port':51820,'allowed':['0.0.0.0/0'],
                'addresses':['10.8.1.2/24'],'mtu':1280,'config':'/tmp/vpn-runtime/wg-0.conf'}

    def test_awg_starts_userspace_and_validates_peer(self):
        commands = []
        def fake_cmd(*args, capture=False, check=True):
            commands.append(args)
            if capture and args[-1] == 'endpoints':
                return 'pubkey 89.36.137.30:51820'
            if capture and args[-1] == 'allowed-ips':
                return 'pubkey 0.0.0.0/0, ::/0'
            return types.SimpleNamespace(returncode=0)
        process = mock.Mock();process.poll.return_value=None
        created, tracked = [], []
        with mock.patch.object(priv, 'cmd', side_effect=fake_cmd), \
             mock.patch.object(priv.subprocess, 'Popen', return_value=process) as popen, \
             mock.patch.object(priv.time, 'sleep'):
            priv.start_tunnel(self.peer('amneziawg'), 'vragabcdef0', '/ip', '/wg', '/awg', '/awg-go', created, tracked)
        popen.assert_called_once_with(['/awg-go','--foreground','vragabcdef0'], stdin=priv.subprocess.DEVNULL)
        self.assertEqual(created, ['vragabcdef0'])
        self.assertEqual(tracked, [process])
        self.assertIn(('/awg','setconf','vragabcdef0','/tmp/vpn-runtime/wg-0.conf'), commands)
        self.assertNotIn(('/ip','link','add','dev','vragabcdef0','type','wireguard'), commands)

    def test_kernel_wg_stays_kernel(self):
        seen = []
        def fake_cmd(*args, capture=False, check=True):
            seen.append(args)
            if capture and args[-1] == 'endpoints': return 'pubkey 89.36.137.30:51820'
            if capture and args[-1] == 'allowed-ips': return 'pubkey 0.0.0.0/0'
            return types.SimpleNamespace(returncode=0)
        with mock.patch.object(priv,'cmd',side_effect=fake_cmd):
            priv.start_tunnel(self.peer('wireguard'), 'vrwg1', '/ip','/wg','/awg','/awg-go',[],[])
        self.assertIn(('/ip','link','add','dev','vrwg1','type','wireguard'), seen)
        self.assertIn(('/wg','setconf','vrwg1','/tmp/vpn-runtime/wg-0.conf'),seen)

    def test_awg_peer_mismatch_fails_closed(self):
        def fake_cmd(*args, capture=False, check=True):
            if capture and args[-1] == 'endpoints': return 'pubkey 89.36.137.99:51820'
            if capture and args[-1] == 'allowed-ips': return 'pubkey 0.0.0.0/0'
            return types.SimpleNamespace(returncode=0)
        process = mock.Mock();process.poll.return_value=None
        with mock.patch.object(priv,'cmd',side_effect=fake_cmd), mock.patch.object(priv.subprocess,'Popen',return_value=process):
            with self.assertRaisesRegex(RuntimeError, 'endpoint mismatch'):
                priv.start_tunnel(self.peer('amneziawg'), 'vragabcdef0','/ip','/wg','/awg','/awg-go',[],[])

if __name__ == '__main__': unittest.main()

class BatchRoutingTests(unittest.TestCase):
    def test_batch_route_installs_exact_destinations_without_shell(self):
        routes = [ipaddress.ip_network(f'10.0.{i}.1/32') for i in range(200)]
        with mock.patch.object(priv.subprocess, 'run') as run:
            priv.apply_split_routes('/ip', routes, 'vrwg0')
        self.assertEqual(run.call_count, 1)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ['/ip', '-4', '-batch', '-'])
        self.assertEqual(kwargs['input'].count('route replace'), 200)
        self.assertNotIn('shell', kwargs)
    def test_batch_route_rejects_injected_interface(self):
        with mock.patch.object(priv.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'invalid split interface'):
                priv.apply_split_routes('/ip', ['10.0.0.0/16'], 'vrwg0; reboot')
        run.assert_not_called()
