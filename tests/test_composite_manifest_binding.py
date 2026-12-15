"""Reproduce sorted-manifest/insertion-order mismatch of shared composite start."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")

def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

compiler = load('vpn_route_manifest_compiler', 'composite.py')
priv = load('vpn_route_manifest_privileged', 'composite_privileged.py')

WG = '''[Interface]
PrivateKey = exampleprivate
Address = {address}
[Peer]
PublicKey = examplepublic
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint}:51820
'''

class ManifestBindingRegression(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'alpha.conf').write_text(WG.format(address='10.8.0.2/32', endpoint='work.test'))
        (self.root / 'beta.conf').write_text(WG.format(address='10.9.0.2/32', endpoint='home.test'))
        self.endpoints = {'work.test': '194.55.235.96', 'home.test': '185.218.193.218'}
        self.policy = {'version': 1, 'connections': {'work': 'work-profile', 'personal': 'home-profile'},
                       'routing': {'default': 'personal', 'rules': [{'via': 'work', 'destinations': ['10.20.0.0/16']}]},
                       'dns': {'default_servers': ['1.1.1.1'], 'rules': []}}
        self.file = self.root / 'policy.json'
        self.lookup = {'work-profile': ('wireguard', self.root / 'alpha.conf'),
                       'home-profile': ('wireguard', self.root / 'beta.conf')}
    def compile(self):
        self.file.write_text(json.dumps(self.policy))
        plan_path, _ = compiler.compile_policy(self.file, self.lookup, self.root, self.endpoints.__getitem__)
        return json.loads(plan_path.read_text())

    def test_sorted_json_can_reverse_compiler_file_order(self):
        plan = self.compile()
        # Historical bug: compiler wrote work -> wg-0 and personal -> wg-1,
        # but JSON sort_keys=True deserializes personal before work.
        self.assertEqual(list(plan['connections']), ['personal', 'work'])
        self.assertEqual([Path(v['config']).name for v in plan['connections'].values()],
                         ['wg-1.conf', 'wg-0.conf'])
        priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

    def test_reversed_policy_order_also_passes(self):
        self.policy['connections'] = {'personal': 'home-profile', 'work': 'work-profile'}
        plan = self.compile()
        self.assertEqual([Path(v['config']).name for v in plan['connections'].values()],
                         ['wg-0.conf', 'wg-1.conf'])
        priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

    def test_backend_mixture_keeps_manifest_file_binding(self):
        # The same order bug affected WG + AWG because the helper used the
        # JSON iteration index instead of each backend's compiled config path.
        awg = self.root / 'amnezia.conf'
        awg.write_text("""[Interface]
PrivateKey = exampleprivate
Address = 10.9.0.2/32
Jc = 4
Jmin = 50
Jmax = 1000
S1 = 15
S2 = 15
H1 = 123456
H2 = 234567
H3 = 345678
H4 = 456789
[Peer]
PublicKey = examplepublic
AllowedIPs = 0.0.0.0/0
Endpoint = home.test:51820
""")
        cli = load('vpn_route_manifest_awg_adapter', 'cli.py')
        def awg_adapter(src, target, resolver):
            return cli.read_amneziawg(src, target.parent, resolver=resolver,
                                      require_full_tunnel=False, config_name=target.name,
                                      metadata_name=target.stem+'.meta.json', details=True)
        self.lookup['home-profile'] = ('amneziawg', awg)
        self.file.write_text(json.dumps(self.policy))
        manifest_file, _ = compiler.compile_policy(
            self.file, self.lookup, self.root, self.endpoints.__getitem__,
            adapters={'amneziawg': awg_adapter})
        plan = json.loads(manifest_file.read_text())
        self.assertEqual([Path(v['config']).name for v in plan['connections'].values()],
                         ['wg-1.conf', 'wg-0.conf'])
        priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

    def test_duplicate_config_reference_fails_closed(self):
        plan = self.compile()
        plan['connections']['work']['config'] = plan['connections']['personal']['config']
        with self.assertRaisesRegex(RuntimeError, 'unsafe compiled VPN configuration'):
            priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

    def test_path_to_uncompiled_file_rejected(self):
        plan = self.compile()
        path = self.root / 'extra.conf'
        path.write_text('dummy')
        path.chmod(0o600)
        plan['connections']['work']['config'] = str(path)
        with self.assertRaisesRegex(RuntimeError, 'unsafe compiled VPN configuration'):
            priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

    def test_symlink_is_rejected(self):
        plan = self.compile()
        target = self.root / 'wg-0.conf'
        target.rename(self.root / 'copy.conf')
        target.symlink_to(self.root / 'copy.conf')
        with self.assertRaisesRegex(RuntimeError, 'unsafe compiled VPN configuration'):
            priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

    def test_invalid_manifest_type_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'invalid compiled VPN configuration metadata'):
            priv.validate_compiled_config_files({'work': 'not a mapping'}, self.root, os.getuid())

    def test_wrong_owner_or_permissions_are_rejected(self):
        plan = self.compile()
        (self.root / 'wg-0.conf').chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, 'unsafe compiled VPN configuration'):
            priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())
        (self.root / 'wg-0.conf').chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'unsafe compiled VPN configuration'):
            priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid()+1)


    def test_three_files_bind_by_index_not_json_order(self):
        plan = self.compile()
        extra = self.root / 'px-2.json'
        extra.write_text('{}')
        extra.chmod(0o600)
        plan['connections']['extra'] = {'kind': 'proxy', 'config': str(extra)}
        ordered = json.loads(json.dumps(plan['connections'], sort_keys=True))
        self.assertEqual(priv.validate_compiled_config_files(
            ordered, self.root, os.getuid()), {'work': 0, 'personal': 1, 'extra': 2})

    def test_three_files_reject_index_collision_across_backends(self):
        plan = self.compile()
        extra = self.root / 'px-1.json'
        extra.write_text('{}')
        extra.chmod(0o600)
        plan['connections']['extra'] = {'kind': 'proxy', 'config': str(extra)}
        with self.assertRaisesRegex(RuntimeError, 'missing or duplicated'):
            priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

    def test_three_files_reject_noncanonical_or_out_of_range_index(self):
        plan = self.compile()
        for filename in ('px-02.json', 'px-3.json', 'px-2.conf'):
            with self.subTest(filename=filename):
                extra = self.root / filename
                extra.write_text('{}')
                extra.chmod(0o600)
                plan['connections']['extra'] = {'kind': 'proxy', 'config': str(extra)}
                with self.assertRaisesRegex(RuntimeError, 'unsafe compiled'):
                    priv.validate_compiled_config_files(plan['connections'], self.root, os.getuid())

if __name__ == '__main__': unittest.main()
