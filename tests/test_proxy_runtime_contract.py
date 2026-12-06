"""Rootless validation of the independent privileged proxy contract."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1] / "src"
spec = importlib.util.spec_from_file_location("proxy_security_contract", ROOT / "proxy_composite_contract.py")
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)


class ProxySecurityTests(unittest.TestCase):
    def config(self):
        return contract.standalone_config({"type":"vless", "tag":"tunnel", "server":"192.0.2.1",
                                           "server_port":443, "uuid":"11111111-1111-4111-8111-111111111111"})

    def test_exact_configuration_and_endpoint(self):
        self.assertEqual(contract.validate_standalone_config(self.config(), "192.0.2.1", 443), self.config())
        for ip, port, network in [("192.0.2.2",443,"tcp"), ("192.0.2.1",80,"tcp"),
                                  ("192.0.2.1",443,"udp"), ("192.0.2.1",443,"both")]:
            with self.assertRaises(ValueError):
                contract.validate_standalone_config(self.config(), ip, port, network)
        for modify in (
            lambda c: c["log"].update(output="/tmp/unsafe"),
            lambda c: c["dns"]["servers"][0].update(server="192.0.2.2"),
            lambda c: c["inbounds"][0].update(auto_redirect=False),
            lambda c: c["route"].update(rules=[]),
            lambda c: c["outbounds"][0].update(multiplex={"enabled":True,"plugin":"/bin/sh"}),
            lambda c: c["outbounds"][0].update(udp_over_tcp={"enabled":True,"detour":"direct"}),
            lambda c: c["outbounds"][0].update(tls={"enabled":True,"reality":{"enabled":True,"public_key":{"path":"/etc/passwd"}}}),
            lambda c: c["outbounds"][0].update(transport={"type":"ws","headers":{"Host":{"path":"/etc/passwd"}}}),
            lambda c: c["outbounds"][0].update(bind_interface="eth0"),
        ):
            cfg = self.config()
            modify(cfg)
            with self.assertRaises(ValueError):
                contract.validate_standalone_config(cfg, "192.0.2.1", 443)

    def test_capture_is_not_reopened_and_rejects_unsafe_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "sing-box.json"
            expected = contract.canonical_json(self.config())
            path.write_bytes(expected)
            path.chmod(0o600)
            captured = contract.capture_private_file(path, os.getuid())
            path.unlink()
            path.write_text("{}")
            path.chmod(0o600)
            result = contract.validate_standalone_config(contract.strict_json(captured), "192.0.2.1", 443)
            self.assertEqual(contract.canonical_json(result), expected)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                contract.capture_private_file(path, os.getuid())
            path.unlink()
            path.symlink_to("/etc/passwd")
            with self.assertRaises(OSError):
                contract.capture_private_file(path, os.getuid())
            path.unlink()
            os.mkfifo(path, 0o600)
            with self.assertRaises(ValueError):
                contract.capture_private_file(path, os.getuid())

    def test_safe_manual_options_and_nested_types(self):
        for kind, fields in (("vmess", {"packet_encoding":"xudp","security":"auto"}),
                             ("vless", {"packet_encoding":"","flow":""})):
            cfg = self.config()
            cfg["outbounds"][0].update(type=kind, **fields)
            cfg["outbounds"][0]["tls"] = {"enabled":True, "disable_sni":False,
                "min_version":"1.2","max_version":"1.3", "alpn":"h2",
                "curve_preferences":["X25519"], "handshake_timeout":"5s"}
            cfg["outbounds"][0]["transport"] = {"type":"grpc", "service_name":"test",
                "permit_without_stream":True}
            self.assertEqual(contract.validate_standalone_config(cfg,"192.0.2.1",443), cfg)
            for unsafe in ({"certificate_path":"/etc/passwd"}, {"client_key_path":"/etc/shadow"},
                           {"spoof":"example.invalid"}, {"kernel_tx":True},
                           {"cipher_suites":[{"path":"/etc/passwd"}]}, {"ech":{"config_path":"/tmp/key"}}):
                broken = json.loads(json.dumps(cfg))
                broken["outbounds"][0]["tls"].update(unsafe)
                with self.assertRaises(ValueError):
                    contract.validate_standalone_config(broken,"192.0.2.1",443)

    def test_manual_quic_uses_only_udp_and_network_list(self):
        source = {"type":"vmess","server":"example.invalid","server_port":443,
                  "uuid":"11111111-1111-4111-8111-111111111111",
                  "network":["tcp","udp"],"tls":{"enabled":True},
                  "transport":{"type":"quic"}}
        out, ip, port, network = contract.prepare_outbound(source, lambda _: "192.0.2.1")
        self.assertEqual(network,"udp")
        cfg = contract.standalone_config(out)
        self.assertEqual(contract.validate_standalone_config(cfg,ip,port,"udp"),cfg)
        for invalid in ("tcp","both"):
            with self.assertRaises(ValueError):
                contract.validate_standalone_config(cfg,ip,port,invalid)
        for transport in ({"type":"quic","path":"/tmp/x"},{"type":"ws","permit_without_stream":True}):
            with self.assertRaises(ValueError):
                contract.prepare_outbound(dict(source,transport=transport),lambda _:"192.0.2.1")

    def test_proxy_resolver_error_is_sanitized(self):
        source = self.config()["outbounds"][0]
        def resolver(_):
            raise OSError("secret-sentinel")
        with self.assertRaisesRegex(ValueError, "^proxy endpoint resolution failed$"):
            contract.prepare_outbound(source, resolver)

    def test_strict_json_and_authority_preservation(self):
        for raw in (b'{"a": 1, "a": 2}', b'{"a": NaN}', b'{"a": 1e999}'):
            with self.assertRaises(ValueError):
                contract.strict_json(raw)
        outbound = {"type":"vless", "server":"authority.example", "server_port":443,
                    "uuid":"11111111-1111-4111-8111-111111111111",
                    "tls":{"enabled":True}, "transport":{"type":"ws","path":"/"}}
        result, _, _, _ = contract.prepare_outbound(outbound, lambda _: "192.0.2.1")
        self.assertEqual(result["tls"]["server_name"], "authority.example")
        self.assertEqual(result["transport"]["headers"]["Host"], "authority.example")
        self.assertEqual(outbound["server"], "authority.example")


if __name__ == "__main__":
    unittest.main()
