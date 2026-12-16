#!/usr/bin/env python3
"""C06 atomic native nftables/dnsmasq parser smoke in an approved test guest."""
import importlib.util
import os
from pathlib import Path
import sys
import uuid

from c06_wireguard_probe import require, run

MODULE = Path(os.environ["VPN_ROUTE_NATIVE_POLICY"])
spec = importlib.util.spec_from_file_location("c06_native_policy", MODULE)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


def main():
    require(os.geteuid() == 0, "root only")
    require(Path("/etc/vpn-route-native-test-vm").is_file(), "not the test VM")
    require(run("systemd-detect-virt", "--vm", check=False).stdout.strip() in
            {"qemu", "kvm"}, "not an approved disposable guest")
    name = "vrpol" + uuid.uuid4().hex[:6]
    peers = {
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
    routing = {"default": "personal",
               "static_routes": {"work": ["10.20.0.0/16"],
                                 "@host": ["192.168.56.0/24"]},
               "domain_routes": {"work": ["work.example"],
                                 "extra": ["media.example"],
                                 "@host": ["public.example"]},
               "direction_priority": ["work", "@host", "extra"]}
    ifaces = {"personal": "vrwg0", "work": "vragabcd12", "extra": "vrpx2"}
    plan = native.build(peers, routing, ifaces, "wan0",
                        "10.200.1.2", "10.200.1.1",
                        {"1.1.1.1": "personal", "10.20.0.53": "work"})
    run("ip", "netns", "add", name)
    try:
        run("ip", "-n", name, "link", "set", "lo", "up")
        run("ip", "netns", "exec", name, "nft", "-f", "-",
            data=plan["nft"])
        out = run("ip", "netns", "exec", name, "nft", "-j", "list",
                  "table", "inet", "vpn_route_guard").stdout
        for expected in ("learned_1", "learned_2", "learned_3",
                         "classify", "translate", "postrouting",
                         "static_1", "static_3"):
            require(expected in out, "missing compiled native policy " + expected)
        # Parse the independently scoped Host INPUT/FORWARD hooks and the
        # exact FORWARD grants; no host firewall is touched in this check.
        bound = native.build_host_transit(
            "vrh_vrabcdef_u1000", "vrveth0", 11, "10.200.1.2",
            peers, [("192.168.56.0/24", "eth0")], "eth0",
            session_tag="vpn-route:vo_vrabcdef-u1000:host")
        run("ip", "netns", "exec", name, "nft", "-f", "-",
            data=bound["nft"])
        run("ip", "netns", "exec", name, "nft", "-f", "-",
            data="table inet filter {\n"
                 " chain forward { type filter hook forward priority 0; policy drop; }\n"
                 "}\n")
        for rule in bound["forward_rules"]:
            run("ip", "netns", "exec", name, "nft", *rule)
        print("PASS native Host INPUT/FORWARD and scoped forwarding rule parser")
        dns = run("ip", "netns", "exec", name, "dnsmasq",
                  "--conf-file=/dev/null", "--no-resolv", "--no-hosts",
                  *plan["dns_flags"], "--test")
        print("PASS native nft policy generation and DNS nftset syntax")
    finally:
        run("ip", "netns", "del", name)
    require(name not in run("ip", "netns", "list").stdout,
            "owned namespace cleanup failed")
    print("PASS policy parser namespace cleanup")


if __name__ == "__main__":
    main()
