"""Regression: dnsmasq must accept CLI options before starting VPNs."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")
spec = importlib.util.spec_from_file_location('vr_composite_dns_preflight', ROOT / 'composite_privileged.py')
priv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(priv)


class DnsmasqCliTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            'default_servers': ['8.8.8.8'],
            'rules': [
                {'via': 'work', 'suffixes': ['company.example'], 'servers': ['10.20.0.53']},
            ],
        }

    def test_supported_options_are_used_and_host_config_is_not_loaded(self):
        argv = priv.dnsmasq_arguments('/nix/store/dnsmasq/bin/dnsmasq', self.policy)
        self.assertIn('--pid-file', argv)
        self.assertNotIn('--no-pid-file', argv)
        self.assertIn('--conf-file=/dev/null', argv)
        self.assertIn('--no-daemon', argv)
        self.assertIn('--listen-address=127.0.0.1', argv)
        self.assertIn('--server=8.8.8.8', argv)
        self.assertIn('--server=/company.example/10.20.0.53', argv)
        self.assertFalse(any(arg.startswith('--interface=') for arg in argv))

    def test_dnsmasq_is_checked_with_same_args_before_launch(self):
        argv = priv.dnsmasq_arguments('/dnsmasq', self.policy)
        with mock.patch.object(priv, 'cmd', return_value='') as checked:
            priv.preflight_dnsmasq(argv)
        checked.assert_called_once_with(*argv, '--test', capture=True)

    def test_bad_dnsmasq_configuration_is_fatal_with_diagnostic(self):
        argv = priv.dnsmasq_arguments('/dnsmasq', self.policy)
        error = subprocess.CalledProcessError(1, ['/dnsmasq'], stderr='bad command line options')
        with mock.patch.object(priv, 'cmd', side_effect=error):
            with self.assertRaisesRegex(RuntimeError, 'DNS forwarder rejected its configuration: bad command line options'):
                priv.preflight_dnsmasq(argv)

    def test_empty_rule_list_produces_only_default_upstream(self):
        argv = priv.dnsmasq_arguments('/dnsmasq', {'default_servers': ['1.1.1.1'], 'rules': []})
        self.assertEqual([arg for arg in argv if arg.startswith('--server=')], ['--server=1.1.1.1'])


if __name__ == '__main__':
    unittest.main()
