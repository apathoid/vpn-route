"""Regression: adjacent /24 AllowedIPs collectively cover normalized /23 routes.

The compiler and privileged namespace helper validate independently, and both
must reject a real coverage gap while accepting equivalent prefix unions.
"""
import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest

ROOT = (Path(__file__).resolve().parents[1] / "src")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compiler = load('vpn_route_coverage_compiler', 'composite.py')
privileged = load('vpn_route_coverage_privileged', 'composite_privileged.py')
cli = load('vpn_route_coverage_cli', 'cli.py')

WG = '''[Interface]
PrivateKey = private
Address = {address}
DNS = {dns}
[Peer]
PublicKey = public
Endpoint = {endpoint}:51820
AllowedIPs = {allowed}
'''

AWG = '''[Interface]
PrivateKey = private
Address = 10.12.0.2/32
DNS = 10.99.0.53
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
PublicKey = public
Endpoint = work.example:51820
AllowedIPs = {allowed}
'''


class AllowedIPsCoverageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.work = self.root / 'work.conf'
        self.personal = self.root / 'personal.conf'
        self.personal.write_text(WG.format(address='10.13.0.2/32', dns='1.1.1.1',
                                           allowed='0.0.0.0/0', endpoint='personal.example'))
        self.allowed = '10.99.0.0/24, 10.99.1.0/24'
        self.work.write_text(WG.format(address='10.12.0.2/32', dns='10.99.0.53',
                                       allowed=self.allowed, endpoint='work.example'))
        self.policy = {
            'version': 1,
            'connections': {'work': 'work', 'personal': 'personal'},
            'routing': {'default': 'personal', 'rules': [{
                'via': 'work', 'destinations': ['10.99.0.0/24', '10.99.1.0/24']}]},
            'dns': {'default_servers': ['1.1.1.1'], 'rules': [{
                'via': 'work', 'suffixes': ['company.example'], 'servers': ['10.99.0.53']}]},
        }
        self.policy_path = self.root / 'policy.json'
        self.save()

    def save(self):
        self.policy_path.write_text(json.dumps(self.policy))

    @staticmethod
    def resolver(host):
        return {'work.example': '194.55.235.96', 'personal.example': '185.218.193.218'}[host]

    def compile(self, *, awg=False):
        lookup = {'work': ('amneziawg' if awg else 'wireguard', self.work),
                  'personal': ('wireguard', self.personal)}
        def awg_adapter(src, target, resolver):
            return cli.read_amneziawg(src, target.parent, resolver=resolver,
                                      require_full_tunnel=False,
                                      config_name=target.name,
                                      metadata_name=target.stem+'.meta.json',
                                      details=True)
        return compiler.compile_policy(self.policy_path, lookup, self.root,
                                       self.resolver,
                                       adapters={'amneziawg': awg_adapter} if awg else None)

    def test_wireguard_two_adjacent_24s_are_accepted_after_route_collapse(self):
        _, manifest = self.compile()
        self.assertEqual(manifest['routes'], ['10.99.0.0/23'])
        self.assertEqual(manifest['connections']['work']['allowed'],
                         ['10.99.0.0/24', '10.99.1.0/24'])
        self.assertIsNone(privileged.first_uncovered_route(
            manifest['routes'], manifest['connections']['work']['allowed']))

    def test_amneziawg_split_peer_uses_same_union_semantics(self):
        self.work.write_text(AWG.format(allowed=self.allowed))
        _, manifest = self.compile(awg=True)
        self.assertEqual(manifest['routes'], ['10.99.0.0/23'])
        self.assertEqual(manifest['connections']['work']['kind'], 'amneziawg')
        self.assertEqual(manifest['connections']['work']['allowed'],
                         ['10.99.0.0/24', '10.99.1.0/24'])
        self.assertIsNone(privileged.first_uncovered_route(
            manifest['routes'], manifest['connections']['work']['allowed']))

    def test_missing_allowedips_half_fails_closed(self):
        # The compiled destination is /23; one /24 is NOT sufficient.
        self.work.write_text(WG.format(address='10.12.0.2/32', dns='10.99.0.53',
                                       allowed='10.99.0.0/24', endpoint='work.example'))
        with self.assertRaisesRegex(ValueError, r'not covered.*10\.99\.0\.0/23'):
            self.compile()
        self.assertEqual(privileged.first_uncovered_route(
            ['10.99.0.0/23'], ['10.99.0.0/24']),
            ipaddress.ip_network('10.99.0.0/23'))

    def test_multiple_allowedips_with_a_gap_still_fail(self):
        for module in (compiler, privileged):
            self.assertEqual(module.first_uncovered_route(
                ['10.99.0.0/23'], ['10.99.0.0/25', '10.99.1.0/24']),
                ipaddress.ip_network('10.99.0.0/23'))

    def test_unsorted_overlapping_allowedips_union(self):
        for module in (compiler, privileged):
            self.assertIsNone(module.first_uncovered_route(
                ['10.99.0.0/23'], ['10.99.1.0/25', '10.99.0.0/24',
                                   '10.99.1.128/25', '10.99.0.0/25']))


if __name__ == '__main__':
    unittest.main()
