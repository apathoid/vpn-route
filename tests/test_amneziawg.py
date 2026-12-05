"""AmneziaWG detection, safe config generation and independent lifecycle."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = (Path(__file__).resolve().parents[1] / "src")
spec = importlib.util.spec_from_file_location("vpnroute_awg", ROOT / "cli.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

PROFILE = """# AmneziaWG legacy with combined Address
[Interface]
PrivateKey = fake-private-key
Address = 10.143.92.14/32, fd64:e20:68a3::f:5c0e/128
DNS = 10.1.0.53, fd64::53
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
PublicKey = fake-public-key
PresharedKey = fake-preshared-key
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = awg.example:51820
PersistentKeepalive = 25
"""


class AWGTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "wireguard" / "xeovo-awg").mkdir(parents=True)
        (self.root / "proxy").mkdir()
        self.src = self.root / "wireguard" / "xeovo-awg" / "xeovo-awg-tr.conf"
        self.src.write_text(PROFILE, encoding="utf-8")
        env = mock.patch.dict(os.environ, {"VPN_ROUTE_PROFILE_DIR": str(self.root)})
        env.start()
        self.addCleanup(env.stop)

    @staticmethod
    def fake_dns(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("89.36.137.30", 0))]

    def test_auto_detect_and_nested_name_and_completion(self):
        entries = cli.profiles()
        self.assertEqual(entries["xeovo-awg/xeovo-awg-tr"][0], "amneziawg")
        self.assertEqual(cli.select_profile(["xeovo-awg", "xeovo-awg-tr", "firefox"], entries),
                         ("xeovo-awg/xeovo-awg-tr", ["firefox"]))
        self.assertIn("xeovo-awg-tr", [value for _, value, _ in
                                      cli.completion_suggestions(["run", "xeovo-awg"])])

    def test_pins_endpoint_and_separates_user_side_settings(self):
        with mock.patch.object(cli.socket, "getaddrinfo", self.fake_dns):
            out, ip, port, transport, dns = cli.read_amneziawg(self.src, self.root)
        self.assertEqual((ip, port, transport, dns), ("89.36.137.30", 51820, "udp", "10.1.0.53"))
        self.assertEqual(out.name, "amneziawg.conf")
        text = out.read_text()
        self.assertIn("Endpoint = 89.36.137.30:51820", text)
        self.assertIn("Jc = 4", text)
        self.assertIn("H4 = 456789", text)
        self.assertIn("PresharedKey = fake-preshared-key", text)
        self.assertNotIn("Address =", text)
        self.assertNotIn("DNS =", text)
        self.assertNotIn("MTU =", text)
        self.assertIn("awg.example:51820", self.src.read_text())
        self.assertEqual(json.loads((self.root / "amneziawg-meta.json").read_text()),
                         {"addresses": ["10.143.92.14/32"], "mtu": 1280})
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "amneziawg-meta.json").stat().st_mode & 0o777, 0o600)

    def test_amneziawg_explicit_directory(self):
        explicit = self.root / "amneziawg"
        explicit.mkdir()
        (explicit / "independent.conf").write_text(PROFILE)
        self.assertEqual(cli.profiles()["independent"][0], "amneziawg")

    def test_rejects_hooks_and_unknown_directives(self):
        for unsafe in ["PostUp = touch /tmp/hacked", "SaveConfig = true", "Table = off", "SomeUnknownKey = abc"]:
            with self.subTest(unsafe=unsafe):
                self.src.write_text(PROFILE.replace("Jc = 4", "Jc = 4\n" + unsafe))
                with self.assertRaisesRegex(ValueError, "Unsupported AmneziaWG"):
                    cli.read_amneziawg(self.src, self.root)

    def test_rejects_non_full_tunnel_or_multiple_peers(self):
        self.src.write_text(PROFILE.replace("0.0.0.0/0, ::/0", "10.0.0.0/8"))
        with self.assertRaisesRegex(ValueError, "full-tunnel"):
            cli.read_amneziawg(self.src, self.root)
        self.src.write_text(PROFILE + "[Peer]\nPublicKey = extra\n")
        with self.assertRaisesRegex(ValueError, "single"):
            cli.read_amneziawg(self.src, self.root)

    def test_namespace_uses_none_provider_not_wireguard_vopono(self):
        captured = {}
        class FakeIn:
            def close(self): pass
        class FakeGuardian:
            pid = os.getpid()
            stdin = FakeIn()
            def __init__(self, args, **kwargs):
                captured["cmd"] = args
                captured["runtime"] = Path(args[-1].split("'", 2)[1]) if False else None
                from shlex import split
                session_args = split(args[-1])
                conf = Path(session_args[2])
                captured["kind"] = session_args[1]
                (conf.parent / 'helper-ready').touch()
                (conf.parent / 'session-ready').touch()
                import threading
                def consume():
                    with (conf.parent / 'stop.fifo').open() as fd:
                        fd.read()
                self.thread = threading.Thread(target=consume, daemon=True)
                self.thread.start()
            def poll(self): return None
            def wait(self, timeout=None):
                self.thread.join(timeout)
            def terminate(self): pass
            def kill(self): pass
        with mock.patch.object(cli.socket, "getaddrinfo", self.fake_dns), \
             mock.patch.dict(os.environ, {
                 "VPN_ROUTE_SESSION_BIN": "/test/session", "VPN_ROUTE_VOPONO_BIN": "/test/vopono",
                 "VPN_ROUTE_PRIVILEGED_BIN": "/test/privileged", "VPN_ROUTE_BWRAP_BIN": "/test/bwrap",
                 "XDG_RUNTIME_DIR": str(self.root),
             }), \
             mock.patch.object(cli.subprocess, "Popen", FakeGuardian):
            with cli.tunnel_session("xeovo-awg/xeovo-awg-tr", "amneziawg", self.src, os.getpid()):
                pass
        self.assertEqual(captured["kind"], "amneziawg")
        self.assertIn("None", captured["cmd"])
        self.assertNotIn("--protocol", captured["cmd"])
        self.assertIn("--no-killswitch", captured["cmd"])

    def test_privileged_endpoint_verification_is_literal_and_unique(self):
        import re
        privileged = (ROOT / "privileged.sh").read_text()
        match = re.search(
            r'if ! awk -v expected="\$\{server_ip\}:\$\{server_port\}" \'(.*?)\' "\$config"; then',
            privileged, re.S
        )
        self.assertIsNotNone(match)
        awk_script = match.group(1)
        for config, valid in [
            ("[Peer]\nEndpoint = 89.36.137.30:51820\n", True),
            ("[Peer]\n  Endpoint =  89.36.137.30:51820   \n", True),
            ("[Peer]\nEndpoint = 89x36x137x30:51820\n", False),
            ("[Peer]\nEndpoint = 89.36.137.31:51820\n", False),
            ("[Peer]\nEndpoint = 89.36.137.30:51821\n", False),
            ("[Peer]\nPublicKey = abc\n", False),
            ("[Peer]\nEndpoint = 89.36.137.30:51820\nEndpoint = 89.36.137.30:51820\n", False),
        ]:
            with self.subTest(config=config):
                file = self.root / "pinned.conf"
                file.write_text(config)
                result = subprocess.run(
                    ["awk", "-v", "expected=89.36.137.30:51820", awk_script, str(file)],
                    capture_output=True, text=True
                )
                self.assertEqual(result.returncode == 0, valid, result.stderr)

    def test_privileged_launch_is_namespace_local_and_uses_unique_interface(self):
        body = (ROOT / "privileged.sh").read_text()
        self.assertIn('awg_iface="awg${ns_name:5:6}"', body)
        self.assertIn('"$VPN_ROUTE_AMNEZIAWG_GO" --foreground "$awg_iface"', body)
        self.assertIn('"$VPN_ROUTE_AWG" setconf "$awg_iface" "$config"', body)
        self.assertIn('route replace "$server_ip/32" via "$wan_gateway"', body)
        self.assertIn('route replace default dev "$awg_iface"', body)
        self.assertIn('stop_child "$awg_pid"', body)
        self.assertIn('oifname "$vpn_iface" accept', body)


if __name__ == '__main__':
    unittest.main()
