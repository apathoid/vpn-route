"""Rootless generalized policy tests; not native packet-path evidence."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1] / 'src'


def load(filename):
    spec = importlib.util.spec_from_file_location(filename, ROOT / (filename + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


policy = load('composite_policy')
dns = load('composite_dns_contract')
compiler = load('composite')
runtime = load('composite_privileged')


class GeneralPolicyTests(unittest.TestCase):
    def normalize(self, rules, default='personal', connections=None):
        if connections is None:
            connections = {'work': 'a', 'personal': 'b', 'extra': 'c'}
        return policy.normalize_routing(connections, {'default': default, 'rules': rules})

    def test_multiple_directions_and_host(self):
        result = self.normalize([
            {'via': 'work', 'destinations': ['10.0.0.1', '10.0.0.0/31'],
             'domains': ['Company.Example.', 'git.company.example']},
            {'via': policy.HOST, 'domains': ['public.example']},
            {'via': 'extra', 'domains': ['media.example']},
            {'via': 'work', 'domains': ['other.example']},
        ])
        self.assertEqual(result['static_routes'], {'work': ['10.0.0.0/31']})
        self.assertEqual(result['domain_routes'], {
            'work': ['company.example', 'other.example'],
            policy.HOST: ['public.example'], 'extra': ['media.example'],
        })
        self.assertEqual(json.loads(json.dumps(result, sort_keys=True))['direction_priority'],
                         ['work', policy.HOST, 'extra'])

    def test_legacy_direct_label_is_a_vpn_not_host(self):
        result = self.normalize([
            {'via': 'direct', 'destinations': ['192.0.2.1']},
            {'via': policy.HOST, 'domains': ['public.example']},
        ], connections={'personal': 'a', 'direct': 'b'})
        self.assertEqual(result['static_routes'], {'direct': ['192.0.2.1/32']})
        self.assertEqual(result['domain_routes'], {policy.HOST: ['public.example']})
        with self.assertRaises(ValueError):
            self.normalize([], default=policy.HOST)
        with self.assertRaises(ValueError):
            self.normalize([], connections={'personal': 'a', policy.HOST: 'b'})

    def test_static_conflicts(self):
        for other in ('extra', policy.HOST):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, 'overlapping static'):
                self.normalize([
                    {'via': 'work', 'destinations': ['10.0.0.0/8']},
                    {'via': other, 'destinations': ['10.1.0.0/16']},
                ])

    def test_adjacent_static_ranges_in_different_directions(self):
        result = self.normalize([
            {'via': 'work', 'destinations': ['192.0.2.0/25']},
            {'via': 'extra', 'destinations': ['192.0.2.128/25']},
        ])
        self.assertEqual(result['static_routes'], {
            'work': ['192.0.2.0/25'], 'extra': ['192.0.2.128/25']})

    def test_suffix_conflicts_order_independent(self):
        for suffix in ('example.org.', 'git.example.org'):
            rules = [{'via': 'work', 'domains': ['Example.Org']},
                     {'via': 'extra', 'domains': [suffix]}]
            for ordered in (rules, list(reversed(rules))):
                with self.subTest(suffix=suffix), self.assertRaisesRegex(ValueError, 'overlapping domain'):
                    self.normalize(ordered)

    def test_suffix_label_boundaries_and_ascii_punycode(self):
        result = self.normalize([
            {'via': 'work', 'domains': ['EXAMPLE.ORG.', 'xn--bcher-kva.example']},
            {'via': 'extra', 'domains': ['notexample.org', 'example.org.other']},
        ])
        self.assertEqual(result['domain_routes']['work'],
                         ['example.org', 'xn--bcher-kva.example'])
        for bad in ('*.example.org', 'a..org', 'a.org..', '192.0.2.1',
                    'a'*64 + '.org', 'a/org', ' a.org', 'bücher.example',
                    '-a.org', 'a-.org', True, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy.normalize_domain(bad)

    def test_invalid_shapes_and_unknown_directions(self):
        for rule in ({'via': []}, {'via': 'missing', 'domains': ['a.org']},
                     {'via': 'work', 'domains': []}, {'via': 'work', 'domains': 'a.org'},
                     {'via': 'work', 'domains': ['a.org'], 'mark': 3},
                     {'via': 'work', 'destinations': ['0.0.0.0/0']},
                     {'via': 'work', 'destinations': ['::/0']},
                     {'via': 'work', 'destinations': [True]}):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.normalize([rule])

    def test_input_limits_count_duplicates_and_repeated_rules(self):
        for field, value, limit in (
                ('destinations', '192.0.2.1', policy.MAX_INPUT_DESTINATIONS),
                ('domains', 'a.org', policy.MAX_DOMAIN_SUFFIXES)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'input limit'):
                self.normalize([
                    {'via': 'work', field: [value] * limit},
                    {'via': 'extra', field: [value]},
                ])

    def test_union_coverage_shared_with_legacy_callers(self):
        for checker in (policy, compiler, runtime):
            self.assertIsNone(checker.first_uncovered_route(
                ['192.0.2.0/24'], ['192.0.2.0/25', '192.0.2.128/25']))
            self.assertEqual(checker.first_uncovered_route(
                ['192.0.2.0/24'], ['192.0.2.0/25']),
                ipaddress.ip_network('192.0.2.0/24'))

    def test_one_vpn_and_host_pure_policy(self):
        result = self.normalize([{'via': policy.HOST, 'domains': ['public.example']}],
                                connections={'personal': 'a'})
        self.assertEqual(result['default'], 'personal')
        self.assertEqual(result['direction_priority'], [policy.HOST])


class NormalizedManifestTests(unittest.TestCase):
    def setUp(self):
        self.connections = {'personal': {}, 'work': {}, 'extra': {}}
        self.rules = [
            {'via': 'work', 'domains': ['work.example'],
             'destinations': ['10.0.0.0/8']},
            {'via': policy.HOST, 'domains': ['public.example']},
            {'via': 'extra', 'domains': ['extra.example']},
        ]
        self.canonical = policy.normalize_routing(
            self.connections, {'default': 'personal', 'rules': self.rules})

    def test_roundtrip_sorted_json_preserves_explicit_order(self):
        wire = json.loads(json.dumps(self.canonical, sort_keys=True))
        self.assertEqual(policy.validate_normalized_routing(self.connections, wire),
                         self.canonical)
        self.assertEqual(wire['direction_priority'], ['work', policy.HOST, 'extra'])

    def test_invalid_priorities_and_unknown_fields(self):
        for changed in (
                {'direction_priority': ['work', 'extra']},
                {'direction_priority': ['work', policy.HOST, 'work']},
                {'direction_priority': ['work', policy.HOST, []]},
                {'direction_priority': ['work', policy.HOST, 'extra', 'missing']},
                {'default': policy.HOST}, {'mark': 66}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                policy.validate_normalized_routing(self.connections,
                                                   self.canonical | changed)

    def test_rejects_noncanonical_lists_and_cross_direction_conflicts(self):
        for changed in (
                {'static_routes': {'work': ['10.1.2.3/8']}},
                {'static_routes': {'work': ['10.0.0.0/8', '10.1.0.0/16']}},
                {'static_routes': {'work': ['10.0.0.0/8'], 'extra': ['10.1.0.0/16']}},
                {'domain_routes': {'work': ['WORK.EXAMPLE'], policy.HOST: ['public.example'],
                                   'extra': ['extra.example']}},
                {'domain_routes': {'work': ['work.example'], policy.HOST: [],
                                   'extra': ['extra.example']}},
                {'domain_routes': {'work': ['work.example'], policy.HOST: ['sub.work.example'],
                                   'extra': ['extra.example']}}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                policy.validate_normalized_routing(self.connections,
                                                   self.canonical | changed)

    def test_proxy_address_allocation_across_octets_and_pool_end(self):
        proxy = load('proxy_composite_contract')
        for index, expected in ((0, '198.18.0.1/30'), (1, '198.18.0.5/30'),
                                (63, '198.18.0.253/30'), (64, '198.18.1.1/30'),
                                (16384, '198.19.0.1/30'), (32767, '198.19.255.253/30')):
            with self.subTest(index=index):
                config, iface, address = proxy.tunnel_config({}, index)
                self.assertEqual(address, expected)
                self.assertEqual(iface, f'vrpx{index}')
                self.assertEqual(config['inbounds'][0]['address'], [address])
                self.assertFalse(config['inbounds'][0]['auto_route'])
        for bad in (-1, 32768, True, 1.0, '1'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                proxy.tunnel_config({}, bad)


class GeneralDnsTests(unittest.TestCase):
    def setUp(self):
        self.connections = {
            'personal': {'endpoint': '192.0.2.1', 'allowed': ['0.0.0.0/0']},
            'work': {'endpoint': '192.0.2.2', 'allowed': ['10.0.0.0/8']},
            'extra': {'endpoint': '192.0.2.3', 'allowed': ['172.16.0.0/12']},
        }
        self.config = {'default_servers': ['198.51.100.1'], 'rules': [
            {'via': 'work', 'suffixes': ['work.example'], 'servers': ['10.0.0.53']},
            {'via': 'extra', 'suffixes': ['extra.example'], 'servers': ['172.16.0.53']},
        ]}

    def normalize(self, **kwargs):
        return dns.normalize_policy(self.config, self.connections, 'personal', **kwargs)

    def test_independent_dns_pins_for_three_vpns(self):
        _, paths = self.normalize()
        self.assertEqual(paths, {'198.51.100.1': 'personal',
                                 '10.0.0.53': 'work', '172.16.0.53': 'extra'})

    def test_third_tunnel_and_default_coverage_are_checked(self):
        self.connections['extra']['allowed'] = ['172.17.0.0/16']
        with self.assertRaisesRegex(ValueError, 'not covered by AllowedIPs'):
            self.normalize()
        self.connections['extra']['allowed'] = ['172.16.0.0/12']
        self.connections['personal']['allowed'] = ['203.0.113.0/24']
        with self.assertRaisesRegex(ValueError, 'not covered by AllowedIPs'):
            self.normalize()

    def test_host_dns_and_cross_direction_pin_are_rejected(self):
        self.config['rules'][1]['via'] = policy.HOST
        with self.assertRaisesRegex(ValueError, 'invalid DNS rule'):
            self.normalize()
        self.config['rules'][1]['via'] = 'extra'
        self.config['rules'][1]['servers'] = ['10.0.0.53']
        with self.assertRaisesRegex(ValueError, 'two different tunnels'):
            self.normalize()

    def test_third_proxy_payload_and_endpoint_checks(self):
        with self.assertRaisesRegex(ValueError, 'requires UDP'):
            self.normalize(proxy_configs={'extra': {'outbounds': [{'network': 'tcp'}]}})
        self.config['rules'][1]['servers'] = ['192.0.2.3']
        with self.assertRaisesRegex(ValueError, 'may not equal VPN endpoint'):
            self.normalize()


if __name__ == '__main__':
    unittest.main()
