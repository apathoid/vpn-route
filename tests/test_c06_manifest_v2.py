"""C06 independent data-plane contract tests. No network privileges needed."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

SRC = Path(__file__).resolve().parents[1] / "src"


def load(name):
    spec = importlib.util.spec_from_file_location("c06_" + name, SRC / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compiler = load("composite")
runtime = load("composite_privileged")
cli = load("cli")
policy_module = load("composite_policy")

WG = """[Interface]
PrivateKey = synthetic-private
Address = {address}
[Peer]
PublicKey = synthetic-public
Endpoint = {endpoint}:51820
AllowedIPs = 0.0.0.0/0
"""


class GeneralManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.lookup = {}
        self.endpoints = {}
        self.refs = {}
        for index, role in enumerate(("personal", "work", "extra")):
            name = role + "-profile"
            endpoint = "192.0.2." + str(index + 11)
            source = self.directory / (role + ".conf")
            source.write_text(WG.format(address=f"10.{80 + index}.0.2/32",
                                        endpoint=name + ".example"))
            self.lookup[name] = ("wireguard", source)
            self.endpoints[name + ".example"] = endpoint
            self.refs[role] = name
        self.profile = {
            "version": 1,
            "connections": self.refs.copy(),
            "routing": {"default": "personal", "rules": [
                {"via": "work", "destinations": ["10.20.0.0/16"],
                 "domains": ["work.example"]},
                {"via": "extra", "domains": ["media.example"]},
                {"via": "@host", "domains": ["direct.example"],
                 "destinations": ["192.168.56.0/24"]},
            ]},
            "dns": {"default_servers": ["1.1.1.1"], "rules": []},
        }
        self.policy_file = self.directory / "profile.json"

    def compile(self, profile=None):
        self.policy_file.write_text(json.dumps(profile or self.profile))
        path, manifest = compiler.compile_policy(
            self.policy_file, self.lookup, self.directory,
            self.endpoints.__getitem__)
        return path, manifest

    def validate(self, plan):
        return runtime.validate_general_manifest(plan, self.directory, os.getuid())

    def test_multi_vpn_and_host_compile_validate_roundtrip(self):
        path, manifest = self.compile()
        self.assertEqual(path.name, "composite.json")
        self.assertEqual(manifest["version"], 2)
        self.assertEqual(manifest["routing"]["direction_priority"],
                         ["work", "extra", "@host"])
        self.assertEqual(self.validate(json.loads(path.read_text()))["indices"],
                         {"personal": 0, "work": 1, "extra": 2})
        self.assertEqual(set(self.validate(manifest)["captured"]), set(self.refs))

    def test_single_vpn_plus_host_and_no_rules(self):
        single = self.profile.copy()
        single["connections"] = {"personal": "personal-profile"}
        single["routing"] = {"default": "personal", "rules": [
            {"via": "@host", "domains": ["outside.example"]},
        ]}
        path, manifest = self.compile(single)
        self.assertEqual(len(manifest["connections"]), 1)
        self.assertEqual(self.validate(manifest)["routing"]["domain_routes"],
                         {"@host": ["outside.example"]})
        single["routing"] = {"default": "personal", "rules": []}
        _, empty = self.compile(single)
        self.assertEqual(empty["version"], 2)
        self.assertEqual(self.validate(empty)["routing"]["direction_priority"], [])

    def test_root_rejects_modified_policy_unknown_fields_and_indices(self):
        _, good = self.compile()
        for change in (
                lambda p: p.update({"unsafe": True}),
                lambda p: p["connections"]["extra"].update({"index": 0}),
                lambda p: p["connections"]["work"].update({"endpoint": "198.51.100.45"}),
                lambda p: p["connections"]["work"].update({"allowed": ["10.0.0.0/8"]}),
                lambda p: p["connections"]["work"].update({"config": str(self.directory / "personal.conf")}),
        ):
            with self.subTest(change=change):
                p = json.loads(json.dumps(good))
                change(p)
                with self.assertRaises((RuntimeError, ValueError, KeyError)):
                    self.validate(p)

    def test_root_accepts_a_distinct_canonical_order(self):
        # The manifest's explicit policy order is the declarative authority:
        # root can revalidate safe canonical ordering, not reconstruct an
        # earlier untrusted source document that is no longer available.
        _, plan = self.compile()
        plan["routing"]["direction_priority"] = ["@host", "extra", "work"]
        self.assertEqual(self.validate(plan)["routing"]["direction_priority"],
                         ["@host", "extra", "work"])

    def test_root_rejects_user_mutation_but_snapshot_does_not_change(self):
        _, plan = self.compile()
        checked = self.validate(plan)
        saved = checked["captured"]["work"]
        conf = Path(plan["connections"]["work"]["config"])
        conf.write_text(conf.read_text().replace("192.0.2.12", "203.0.113.25"))
        self.assertIn(b"192.0.2.12", saved)
        with self.assertRaises(RuntimeError):
            self.validate(plan)

    def test_root_rejects_overlapping_connected_interfaces(self):
        _, plan = self.compile()
        plan["connections"]["work"]["addresses"] = ["10.80.0.2/32"]
        with self.assertRaisesRegex(RuntimeError, "overlapping connected"):
            self.validate(plan)
        plan["connections"]["work"]["addresses"] = ["10.81.0.2/32"]
        self.assertEqual(len(self.validate(plan)["indices"]), 3)

    def test_legacy_manifest_stays_v1_and_is_not_v2(self):
        legacy = self.profile.copy()
        legacy["connections"] = {k: self.refs[k] for k in ("personal", "work")}
        legacy["routing"] = {"default": "personal", "rules": [
            {"via": "work", "destinations": ["10.20.0.0/16"]},
        ]}
        _, plan = self.compile(legacy)
        self.assertEqual(plan["version"], 1)
        self.assertEqual(set(plan),
                         {"version", "default", "split", "routes", "connections", "dns"})
        with self.assertRaises(RuntimeError):
            self.validate(plan)

    def test_general_capture_uses_same_dependencies_and_digest(self):
        self.policy_file.write_text(json.dumps(self.profile))
        entries = {name: (kind, path) for name, (kind, path) in self.lookup.items()}
        captured = cli.capture_profile("composite", self.policy_file, entries)
        self.assertEqual(set(captured.dependencies), set(self.lookup))
        digest = cli.profile_digest(captured)
        source = self.lookup["extra-profile"][1]
        source.write_text(source.read_text() + "# later changed\n")
        self.assertEqual(cli.profile_digest(captured), digest)
        newer = cli.capture_profile("composite", self.policy_file, entries)
        self.assertNotEqual(cli.profile_digest(newer), digest)

    def test_rejects_dynamic_suffix_with_partial_allowedips(self):
        original = self.lookup["work-profile"][1]
        original.write_text(original.read_text().replace(
            "AllowedIPs = 0.0.0.0/0", "AllowedIPs = 10.0.0.0/8"))
        with self.assertRaisesRegex(ValueError, "full IPv4 AllowedIPs"):
            self.compile()

    def test_rejects_dns_pin_conflict_with_static_direct(self):
        modified = json.loads(json.dumps(self.profile))
        modified["routing"]["rules"][-1]["destinations"] = ["1.1.1.1"]
        with self.assertRaisesRegex(ValueError, "DNS pin conflicts"):
            self.compile(modified)


if __name__ == "__main__":
    unittest.main()
