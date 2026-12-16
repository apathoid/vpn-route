"""Rootless compiler and precedence tests for C06 native policy.

Actual nft syntax, packet-path counters, source/NAT and FIB are verified by
the separate disposable NixOS native suite, not by inspecting strings here.
"""
import importlib.util
import pathlib
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src"
spec = importlib.util.spec_from_file_location("c06_native_policy", SOURCE / "composite_native_policy.py")
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class NativePolicyTests(unittest.TestCase):
    def setUp(self):
        self.peers = {
            "personal": {"index": 0, "kind": "wireguard",
                         "addresses": ["10.77.0.2/30"],
                         "endpoint": "192.0.2.1", "port": 51820,
                         "network": "udp"},
            "work": {"index": 1, "kind": "amneziawg",
                     "addresses": ["10.78.0.2/30"],
                     "endpoint": "198.51.100.1", "port": 51820,
                     "network": "udp"},
            "extra": {"index": 2, "kind": "proxy",
                      "addresses": ["198.18.0.9/30"],
                      "endpoint": "203.0.113.1", "port": 443,
                      "network": "tcp"},
        }
        self.ifaces = {"personal": "vrwg0", "work": "vragabc1231", "extra": "vrpx2"}
        self.routing = {"default": "personal",
                        "static_routes": {"work": ["10.20.0.0/16"],
                                          "@host": ["192.168.56.0/24"]},
                        "domain_routes": {"work": ["work.example"],
                                          "extra": ["media.example"],
                                          "@host": ["public.example"]},
                        "direction_priority": ["work", "@host", "extra"]}

    def build(self):
        return native.build(self.peers, self.routing, self.ifaces, "wan0",
                            "10.200.1.2", "10.200.1.1",
                            {"1.1.1.1": "personal", "10.20.0.53": "work"})

    def test_exact_native_direction_precedence(self):
        plan = self.build()
        script = plan["nft"]
        self.assertIn('set learned_1 { type ipv4_addr; size 4096; }', script)
        self.assertIn('set learned_2 { type ipv4_addr; size 4096; }', script)
        self.assertIn('set learned_3 { type ipv4_addr; size 4096; }', script)
        self.assertLess(script.index('ip daddr @learned_1 oifname'),
                        script.index('ip daddr @learned_2 oifname'))
        self.assertLess(script.index('ip daddr @learned_2 oifname'),
                        script.index('ip daddr @learned_3 oifname'))
        self.assertLess(script.index('ip daddr @static_3 ip daddr @learned_1 drop'),
                        script.index('ip daddr @static_3 oifname'))
        self.assertIn('type filter hook postrouting priority 110; policy drop', script)
        self.assertIn('snat ip to 10.78.0.2', script)
        self.assertIn('snat ip to 198.18.0.9', script)
        self.assertIn('snat ip to 10.200.1.2', script)
        self.assertIn('ct status dnat counter accept', script)
        self.assertEqual(plan["marked"], ["work", "extra", "@host"])
        self.assertEqual(plan["dns_flags"], [
            "--nftset=/work.example/4#inet#vpn_route_guard#learned_1",
            "--nftset=/media.example/4#inet#vpn_route_guard#learned_2",
            "--nftset=/public.example/4#inet#vpn_route_guard#learned_3",
        ])

    def test_static_only_needs_no_marked_tables_or_dummy(self):
        self.routing["domain_routes"] = {}
        self.routing["direction_priority"] = ["work", "@host"]
        plan = self.build()
        self.assertFalse(plan["dynamic"])
        self.assertFalse(plan["dynamic_routes"])
        self.assertFalse(plan["dns_flags"])
        self.assertNotIn("chain classify", plan["nft"])
        self.assertNotIn("chain translate", plan["nft"])
        self.assertEqual(len(plan["static_routes"]), 2)

    def test_dynamic_default_needs_no_redundant_table(self):
        self.routing["domain_routes"] = {"personal": ["default.example"],
                                         "@host": ["public.example"]}
        self.routing["direction_priority"] = ["personal", "@host"]
        plan = self.build()
        self.assertEqual(plan["marked"], ["@host"])
        self.assertEqual([x for x in plan["dynamic_routes"] if x[:2] == ("route", "replace")],
                         [("route", "replace", "default", "via", "10.200.1.1",
                           "dev", "wan0", "src", "10.200.1.2", "table", "103")])
        self.assertIn("ip daddr @learned_0 return", plan["nft"])

    def test_table_rules_have_terminal_prohibit(self):
        commands = self.build()["dynamic_routes"]
        for role in ("work", "extra", "@host"):
            lookups = [x for x in commands if len(x) > 5 and x[-2:] ==
                       ("lookup", str(100 + (3 if role == "@host" else self.peers[role]["index"])))]
            self.assertEqual(len(lookups), 1)
        self.assertEqual(len([x for x in commands if x[-1] == "prohibit"]), 3)


    def test_scoped_host_grants_use_gc_compatible_owner(self):
        plan = native.build_host_transit(
            "vrh_vrabcdef_u1000", "veth0", 11, "10.200.1.2",
            self.peers, [], "eth0",
            session_tag="vpn-route:vo_vrabcdef-u1000:host")
        self.assertTrue(all('vpn-route:vo_vrabcdef-u1000:host:' in rule[-1]
                            for rule in plan["forward_rules"]))
        self.assertEqual(plan["table"], "vrh_vrabcdef_u1000")

    def test_scoped_host_direct_only_matches_identified_session(self):
        plan = native.build_host_transit(
            "vrh_ab1234_u1000", "veth0", 11, "10.200.1.2", self.peers,
            [("192.168.56.0/24", "eth0")], "hostwg")
        script = plan["nft"]
        self.assertIn("type filter hook input priority 50; policy accept", script)
        self.assertIn('iif 11 iifname "veth0" counter drop', script)
        self.assertIn('iif 11 iifname "veth0" ct status dnat counter drop', script)
        self.assertIn('oifname "hostwg" counter accept', script)
        self.assertIn('ip daddr 192.168.56.0/24 counter accept', script)
        self.assertIn('oif 11 oifname "veth0" ip daddr 10.200.1.2 ct state', script)
        self.assertEqual(len(plan["forward_rules"]), 3)

    def test_host_scope_rejects_untrusted_identity_and_routes(self):
        for table, iface, idx, src, paths, dynamic in (
                ("unsafe;drop", "veth0", 11, "10.200.1.2", [], None),
                ("vrh_a", "bad iface", 11, "10.200.1.2", [], None),
                ("vrh_a", "veth0", 0, "10.200.1.2", [], None),
                ("vrh_a", "veth0", 11, "10.200.1.2", [("0.0.0.0/0", "??")], None),
                ("vrh_a", "veth0", 11, "10.200.1.2", [], "very-long-interface-name"),
        ):
            with self.subTest(table=table, iface=iface):
                with self.assertRaises(ValueError):
                    native.build_host_transit(table, iface, idx, src, self.peers,
                                              paths, dynamic)

    def test_rejects_duplicate_interfaces_and_invalid_strings(self):
        self.ifaces["extra"] = "vrwg0"
        with self.assertRaises(ValueError):
            self.build()
        for bad in ("vrpx0;DROP", "", "a" * 16, "x/x"):
            with self.subTest(bad=bad):
                self.ifaces["extra"] = bad
                with self.assertRaises(ValueError):
                    self.build()


if __name__ == "__main__":
    unittest.main()
