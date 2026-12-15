#!/usr/bin/env python3
"""Disposable guest: real vopono WAN/NAT and independent host authorization.
No real uplink, VPN profile, or production permission is used.
"""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import select
import shlex
import subprocess
import sys
import tempfile
import time
import uuid

from c06_wireguard_probe import FLOW_CLIENT, PEER, UDP_CLIENT, require, run

STATIC = "203.0.113.10"
DYNAMIC = "203.0.113.11"
UNLISTED = "203.0.113.12"
HOST_ADDR = "192.0.2.1"
PEER_ADDR = "192.0.2.2"


def main():
    require(os.geteuid() == 0, "root inside disposable VM required")
    require(Path("/etc/vpn-route-native-test-vm").is_file(), "test VM marker missing")
    require(run("systemd-detect-virt", "--vm", check=False).stdout.strip()
            in {"qemu", "kvm"}, "QEMU/KVM guest required")
    require(not run("ip", "netns", "list").stdout.strip(), "fresh guest required")
    require(run("nft", "list", "table", "inet", "vopono_nat",
                check=False).returncode != 0, "existing vopono NAT")
    require(run("nft", "list", "table", "inet", "vopono_bridge",
                check=False).returncode != 0, "existing vopono bridge")
    os.umask(0o077)
    user = pwd.getpwnam("vpnroute-test")
    suffix = uuid.uuid4().hex[:6]
    base_client = "vo_vr" + suffix
    client = f"{base_client}-u{user.pw_uid}"
    peer = "vrpeer" + suffix
    uplink = "vrup" + suffix
    table = "vr_direct_" + suffix
    processes = []
    logs = []
    routes = []
    peer_created = False
    host_guard = False
    vopono = None
    errors = []

    def ns(name, *args, **kw):
        return run("ip", "netns", "exec", name, *args, **kw)

    def cip(*args, **kw):
        return run("ip", "-n", client, *args, **kw)

    def start(label, args):
        log = directory / (label + ".log")
        with log.open("w") as stream:
            proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=subprocess.STDOUT)
        processes.append(proc)
        logs.append(log)
        return proc, log

    def ready(proc, log):
        until = time.monotonic() + 8
        while time.monotonic() < until:
            require(proc.poll() is None, f"{log.name} exited")
            if "READY" in log.read_text():
                return
            time.sleep(0.1)
        raise RuntimeError(f"{log.name} not ready")

    def app_argv(*args):
        return ["ip", "netns", "exec", client, "setpriv", "--reuid",
                str(user.pw_uid), "--regid", str(user.pw_gid), "--clear-groups",
                "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
                "--no-new-privs", *args]

    def app(*args, **kw):
        return run(*app_argv(*args), **kw)

    def sample_flow(proc):
        require(proc.poll() is None, "active Direct flow client exited")
        proc.stdin.write("sample\n")
        proc.stdin.flush()
        require(bool(select.select([proc.stdout], [], [], 8)[0]), "active Direct flow sample timeout")
        return json.loads(proc.stdout.readline())

    def start_flow(expected):
        log = directory / ("active-" + uuid.uuid4().hex[:6] + ".log")
        with log.open("w") as stream:
            proc = subprocess.Popen(app_argv(sys.executable, "-u", "-c", FLOW_CLIENT, DYNAMIC),
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=stream, text=True)
        processes.append(proc)
        logs.append(log)
        require(sample_flow(proc) == {"tcp": "DIRECT:" + expected,
                                      "udp": "DIRECT:" + expected},
                "initial persistent flow did not reach expected path")
        return proc

    def changed_flow(proc, old_path, expected):
        before = quiet_count(DYNAMIC, old_path)
        result = sample_flow(proc)
        after = quiet_count(DYNAMIC, old_path)
        require(after == before, "old source observed after Direct reclassification")
        require(all(value is None or value == "DIRECT:" + expected
                    for value in result.values()), "active flow wrong source")
        print("PASS active Direct flow reclassification", old_path, result, before, after, flush=True)
        proc.stdin.write("stop\n")
        proc.stdin.flush()
        proc.wait(timeout=5)
        require(proc.returncode == 0, "persistent Direct flow client failed")
        proc.stdin.close()
        proc.stdout.close()

    def tcp(target, check=True):
        return app("curl", "--noproxy", "*", "-fsS", "--connect-timeout", "2",
                   "--max-time", "4", f"http://{target}:18080", check=check)

    def udp(target, check=True):
        return app(sys.executable, "-c", UDP_CLIENT, target, check=check)

    def count(target, path=None):
        name = "p" + target.rsplit(".", 1)[1] + ("_" + path if path else "")
        out = ns(peer, "nft", "-j", "list", "counter", "inet", "receive", name)
        return next(x["counter"]["packets"] for x in json.loads(out.stdout)["nftables"]
                    if "counter" in x)

    def host_rejected():
        out = run("nft", "-j", "list", "counter", "inet", table, "host_reject")
        return next(x["counter"]["packets"] for x in json.loads(out.stdout)["nftables"]
                    if "counter" in x)

    def quiet_count(target, path=None):
        old = count(target, path)
        for _ in range(10):
            time.sleep(0.5)
            new = count(target, path)
            if old == new:
                return new
            old = new
        raise RuntimeError("receiver did not become quiet")

    def allow(target, expected=HOST_ADDR):
        before = quiet_count(target)
        require(tcp(target).stdout.strip() == "DIRECT:" + expected,
                "TCP remote source mismatch")
        require(udp(target).stdout.strip() == "DIRECT:" + expected,
                "UDP remote source mismatch")
        require(quiet_count(target) > before, "no receiver packets")

    def deny(target):
        before = quiet_count(target)
        require(tcp(target, check=False).returncode != 0, "unexpected TCP success")
        require(udp(target, check=False).returncode != 0, "unexpected UDP success")
        require(quiet_count(target) == before, "unexpected receiver packets")

    def host_rules(source, index, delegated, vpn_transport=False, static=True, name=None):
        # Test-only host policy. The delegated variant is confined to a veth
        # ending in the synthetic receiver. Never apply it to a real uplink.
        if name is None:
            name = next(link["ifname"] for link in json.loads(run("ip", "-j", "link").stdout)
                        if link["ifindex"] == index)
        ingress = f'iif {index} iifname "{name}"'
        egress = f'oif {index} oifname "{name}"'
        dest = "" if delegated else "ip daddr " + STATIC
        payload = (f'add rule inet {table} forward {ingress} oifname "{uplink}" ip saddr {source} {dest} counter accept'
                   if delegated or static else "")
        transport = (f"add rule inet {table} forward {ingress} oifname {uplink} ip saddr {source} ip daddr {PEER_ADDR} udp dport 51820 counter accept\n"
                     f"add rule inet {table} forward {ingress} ip daddr {PEER_ADDR} counter drop") if vpn_transport else ""
        run("nft", "-f", "-", data=f"""
flush chain inet {table} forward
add rule inet {table} forward {ingress} ct status dnat drop
{transport}
{payload}
add rule inet {table} forward iifname "{uplink}" {egress} ip daddr {source} ct state established,related counter accept
add rule inet {table} forward counter name host_reject drop
""")

    def wg_default(wan, gateway):
        keys = []
        public = []
        for role in ("client", "peer"):
            key = run("wg", "genkey").stdout
            path = directory / ("synthetic-" + role + ".key")
            path.write_text(key)
            path.chmod(0o600)
            keys.append(str(path))
            public.append(run("wg", "pubkey", data=key).stdout.strip())
        cip("link", "add", "wgprobe", "type", "wireguard")
        run("ip", "-n", peer, "link", "add", "wgprobe", "type", "wireguard")
        ns(client, "wg", "set", "wgprobe", "private-key", keys[0],
           "peer", public[1], "allowed-ips", "0.0.0.0/0",
           "endpoint", PEER_ADDR + ":51820")
        ns(peer, "wg", "set", "wgprobe", "private-key", keys[1], "listen-port", "51820",
           "peer", public[0], "allowed-ips", "10.99.0.2/32")
        cip("addr", "add", "10.99.0.2/30", "dev", "wgprobe")
        run("ip", "-n", peer, "addr", "add", "10.99.0.1/30", "dev", "wgprobe")
        cip("link", "set", "wgprobe", "up")
        run("ip", "-n", peer, "link", "set", "wgprobe", "up")
        cip("route", "replace", PEER_ADDR + "/32", "via", gateway, "dev", wan)
        cip("route", "replace", STATIC + "/32", "via", gateway, "dev", wan)
        cip("route", "replace", "default", "dev", "wgprobe", "src", "10.99.0.2")

    def final_guard(wan, source):
        # A separate chain references the same native set; no second address state.
        ns(client, "nft", "-f", "-", data=f"""
add chain inet direct_probe final {{ type filter hook postrouting priority 110; policy drop; }}
add rule inet direct_probe final oifname "lo" accept
add rule inet direct_probe final ip daddr {PEER_ADDR} udp dport 51820 oifname "{wan}" ip saddr {source} accept
add rule inet direct_probe final ip daddr {STATIC} oifname "{wan}" ip saddr {source} accept
add rule inet direct_probe final ip daddr {STATIC} drop
add rule inet direct_probe final ip daddr @learned oifname "{wan}" ip saddr {source} accept
add rule inet direct_probe final ip daddr @learned drop
add rule inet direct_probe final oifname "wgprobe" ip saddr 10.99.0.2 accept
""")

    def host_scope_faults(wan, source, index):
        # Test the independently enforced host boundary while namespace final
        # guard is absent. All payload targets remain synthetic.
        wrong = str(ipaddress.IPv4Address(source) + 1)
        ns(client, "nft", "flush", "chain", "inet", "direct_probe", "final")
        ns(client, "nft", "delete", "chain", "inet", "direct_probe", "final")
        cip("addr", "add", wrong + "/32", "dev", wan)
        try:
            before = quiet_count(STATIC)
            rejected = host_rejected()
            tcp_wrong = app("curl", "--noproxy", "*", "--interface", wrong, "-fsS",
                            "--connect-timeout", "2", "--max-time", "4",
                            f"http://{STATIC}:18080", check=False)
            udp_wrong = app(sys.executable, "-c",
                            "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                            "s.settimeout(2); s.bind((sys.argv[1],0)); "
                            "s.sendto(b'wrong-source',(sys.argv[2],18081)); s.recvfrom(1024)",
                            wrong, STATIC, check=False)
            require(tcp_wrong.returncode != 0 and udp_wrong.returncode != 0 and
                    quiet_count(STATIC) == before, "wrong source escaped host boundary")
            require(host_rejected() > rejected, "wrong-source packets did not reach host rejection rule")
        finally:
            cip("addr", "del", wrong + "/32", "dev", wan)
            final_guard(wan, source)
        allow(STATIC)
        print("PASS host source scope with namespace final guard absent", flush=True)

        # Another namespace has a working link/default route but no grant.
        other, other_link = "vrother" + suffix, "vrx" + suffix
        run("ip", "netns", "add", other)
        try:
            run("ip", "link", "add", other_link, "type", "veth", "peer", "name",
                "uplink", "netns", other)
            run("ip", "addr", "add", "198.51.100.1/30", "dev", other_link)
            run("ip", "link", "set", other_link, "up")
            run("ip", "-n", other, "link", "set", "lo", "up")
            run("ip", "-n", other, "addr", "add", "198.51.100.2/30", "dev", "uplink")
            run("ip", "-n", other, "link", "set", "uplink", "up")
            run("ip", "-n", other, "route", "add", "default", "via", "198.51.100.1")
            before = quiet_count(DYNAMIC)
            rejected = host_rejected()
            result = ns(other, "curl", "--noproxy", "*", "-fsS", "--connect-timeout",
                        "2", "--max-time", "4", f"http://{DYNAMIC}:18080", check=False)
            require(result.returncode != 0 and quiet_count(DYNAMIC) == before,
                    "foreign namespace obtained Direct transit")
            require(host_rejected() > rejected, "foreign packets did not reach host rejection rule")
            print("PASS foreign namespace denied Direct", flush=True)
            links = json.loads(run("ip", "-j", "link").stdout)
            host_name = next(link["ifname"] for link in links if link["ifindex"] == index)
            other_index = next(link["ifindex"] for link in links if link["ifname"] == other_link)
            # Stale grant identity combinations: name-only or index-only
            # must not authorize the current session. This is not a claim
            # of proof against simultaneous privileged recreation of both.
            host_rules(source, index, True, vpn_transport=True, name=other_link)
            rejected = host_rejected()
            deny(DYNAMIC)
            require(host_rejected() > rejected, "name mismatch did not reach host rejection rule")
            host_rules(source, other_index, True, vpn_transport=True, name=host_name)
            rejected = host_rejected()
            deny(DYNAMIC)
            require(host_rejected() > rejected, "index mismatch did not reach host rejection rule")
            host_rules(source, index, True, vpn_transport=True)
            allow(DYNAMIC)
            print("PASS mismatched host veth name/index grants rejected", flush=True)
        finally:
            run("ip", "netns", "del", other)

    def route_snapshot(label):
        print("FIB observation:", label, flush=True)
        for args in (("link", "show", "dev", "wgprobe"),
                     ("-4", "route", "show", "table", "all"),
                     ("-4", "rule", "show"),
                     ("-4", "route", "get", DYNAMIC),
                     ("-4", "route", "get", DYNAMIC, "mark", "0x66"),
                     ("-4", "route", "get", UNLISTED)):
            result = cip(*args, check=False)
            print("ip", *args, "rc=", result.returncode, result.stdout, result.stderr, flush=True)
        print(ns(client, "nft", "list", "chain", "inet", "direct_probe", "classify").stdout, flush=True)

    def default_link_fault(wan, source):
        # Record the baseline failure, then test a non-transmitting route
        # seed. It is not a WAN/default fallback and must never carry traffic
        # to a receiver even with the final guard missing.
        cip("link", "set", "wgprobe", "down")
        try:
            route_snapshot("default WG down, no seed")
            deny(UNLISTED)
            before = quiet_count(DYNAMIC)
            t, u = tcp(DYNAMIC, check=False), udp(DYNAMIC, check=False)
            print("OBSERVED no-seed Direct tcp/udp rc", t.returncode, u.returncode, flush=True)
            if t.returncode or u.returncode:
                require(quiet_count(DYNAMIC) == before, "partial no-seed traffic requires investigation")
            else:
                require(t.stdout.strip() == u.stdout.strip() == "DIRECT:" + HOST_ADDR,
                        "unexpected no-seed receiver source")
        finally:
            cip("link", "set", "wgprobe", "up")
            cip("route", "replace", "default", "dev", "wgprobe", "src", "10.99.0.2")
        # Prefer the live default VPN; if link-down routes are ignored,
        # only a lower-preference namespace-local dummy sink is selected.
        # The route-output hook can then classify before the sink drops.
        setting = "/proc/sys/net/ipv4/conf/wgprobe/ignore_routes_with_linkdown"
        old = ns(client, "cat", setting).stdout.strip()
        cip("link", "add", "vrseed", "type", "dummy")
        try:
            cip("link", "set", "vrseed", "up")
            ns(client, "sh", "-c", 'printf "%s" "$1" > "$2"', "sh", "1", setting)
            cip("route", "add", "default", "dev", "vrseed", "src", source, "metric", "32760")
            allow(UNLISTED, "10.99.0.2")
            allow(DYNAMIC)
            cip("link", "set", "wgprobe", "down")
            route_snapshot("default WG down, dummy seed")
            deny(UNLISTED)
            allow(DYNAMIC)
            allow(STATIC)
            ns(client, "nft", "-f", "-", data="""
flush chain inet direct_probe final
delete chain inet direct_probe final
""")
            try:
                deny(UNLISTED)
                allow(DYNAMIC)
                print("PASS dummy seed with final guard absent: unlisted still has no receiver", flush=True)
            finally:
                final_guard(wan, source)
            cip("route", "del", "default", "dev", "wgprobe", check=False)
            route_snapshot("default WG route absent, dummy seed")
            deny(UNLISTED)
            allow(DYNAMIC)
            print("PASS non-transmitting route seed preserves Direct through default link/route loss", flush=True)
        finally:
            cip("link", "set", "wgprobe", "up")
            cip("route", "replace", "default", "dev", "wgprobe", "src", "10.99.0.2")
            cip("link", "del", "vrseed")
            ns(client, "sh", "-c", 'printf "%s" "$1" > "$2"', "sh", old, setting)
        allow(UNLISTED, "10.99.0.2")
        allow(DYNAMIC)

    def pbr_candidate(wan, gateway, source, index, resolver):
        # Independent route and final guard constraints, not two copies of
        # DNS state. The actual default path is a kernel WG tunnel.
        wg_default(wan, gateway)
        cip("route", "add", "default", "via", gateway, "dev", wan,
            "src", source, "table", "100")
        cip("rule", "add", "pref", "100", "fwmark", "0x66", "lookup", "100")
        cip("rule", "add", "pref", "101", "fwmark", "0x66", "prohibit")
        ns(client, "nft", "-f", "-", data=f"""
delete table inet direct_probe
table inet direct_probe {{
    set learned {{ type ipv4_addr; size 64; }}
    chain classify {{
        type route hook output priority mangle; policy accept;
        ip daddr @learned counter meta mark set 0x66
    }}
    chain translate {{
        type nat hook postrouting priority srcnat; policy accept;
        ip daddr @learned oifname "{wan}" snat ip to {source}
    }}
}}
""")
        final_guard(wan, source)
        host_rules(source, index, True, vpn_transport=True)
        allow(UNLISTED, "10.99.0.2")
        allow(STATIC)
        allow(DYNAMIC, "10.99.0.2")
        active = start_flow("10.99.0.2")
        answer = app("dig", "+short", "+time=2", "+tries=1", "@127.0.0.1",
                     "integrated.direct.test", "A")
        require(answer.stdout.strip() == DYNAMIC, "integrated native DNS answer mismatch")
        ns(client, "nft", "get", "element", "inet", "direct_probe", "learned", "{", DYNAMIC, "}")
        print("PASS integrated native DNS learning with real VPN default", flush=True)
        changed_flow(active, "vpn", HOST_ADDR)
        allow(DYNAMIC)
        active = start_flow(HOST_ADDR)
        ns(client, "nft", "delete", "element", "inet", "direct_probe", "learned", "{", DYNAMIC, "}")
        changed_flow(active, "direct", "10.99.0.2")
        allow(DYNAMIC, "10.99.0.2")
        ns(client, "nft", "add", "element", "inet", "direct_probe", "learned", "{", DYNAMIC, "}")
        allow(DYNAMIC)
        print("PASS integrated WG default, static Direct, learned PBR Direct", flush=True)

        ns(client, "nft", "-f", "-", data="""
flush chain inet direct_probe final
delete chain inet direct_probe final
""")
        allow(UNLISTED, "10.99.0.2")
        allow(DYNAMIC)
        before = quiet_count(UNLISTED)
        denied = app("curl", "--noproxy", "*", "--interface", "if!" + wan,
                     "-fsS", "--connect-timeout", "2", "--max-time", "4",
                     f"http://{UNLISTED}:18080", check=False)
        require(denied.returncode != 0 and quiet_count(UNLISTED) == before,
                "bound WAN socket bypassed independent routing constraint")
        print("PASS final guard loss: unlisted traffic still WG; bound WAN TCP blocked", flush=True)
        # Real reachable host listener; deny INPUT independently of namespace guard.
        host_service, host_log = start("host-input", [sys.executable, "-u", "-c",
                                                      PEER, gateway, "HOST"])
        ready(host_service, host_log)
        require(run("curl", "--noproxy", "*", "-fsS", "--max-time", "3",
                    f"http://{gateway}:18080").stdout.startswith("HOST:"),
                "host listener positive control failed")
        require(run(sys.executable, "-c", UDP_CLIENT, gateway).stdout.startswith("HOST:"),
                "host UDP listener positive control failed")
        require(tcp(gateway, check=False).returncode != 0 and
                udp(gateway, check=False).returncode != 0,
                "host-local listener reachable after namespace guard loss")
        print("PASS independent host INPUT denial with guard absent and live listener", flush=True)
        final_guard(wan, source)
        # Host-side translation to an unlisted peer destination must not
        # silently convert an authorized static Direct flow.
        run("nft", "-f", "-", data=f"""
add chain inet {table} test_dnat {{ type nat hook prerouting priority -100; policy accept; }}
add rule inet {table} test_dnat iif {index} ip daddr {STATIC} tcp dport 18080 dnat ip to {UNLISTED}
add rule inet {table} test_dnat iif {index} ip daddr {STATIC} udp dport 18081 dnat ip to {UNLISTED}
""")
        before = quiet_count(UNLISTED)
        deny(STATIC)
        require(quiet_count(UNLISTED) == before, "host DNAT leaked to unlisted receiver")
        run("nft", "-f", "-", data=f"""
flush chain inet {table} test_dnat
delete chain inet {table} test_dnat
""")
        print("PASS host DNAT blocked at independent FORWARD boundary", flush=True)
        ns(client, "nft", "flush", "chain", "inet", "direct_probe", "classify")
        deny(DYNAMIC)
        print("PASS classifier loss with learned set/guard intact: no wrong VPN", flush=True)
        ns(client, "nft", "add", "rule", "inet", "direct_probe", "classify",
           "ip", "daddr", "@learned", "counter", "meta", "mark", "set", "0x66")
        cip("route", "del", "default", "table", "100")
        deny(DYNAMIC)
        allow(UNLISTED, "10.99.0.2")
        print("PASS learned Direct route loss: no fallback; unrelated VPN works", flush=True)
        cip("route", "add", "default", "via", gateway, "dev", wan,
            "src", source, "table", "100")
        cip("route", "replace", "default", "via", gateway, "dev", wan)
        deny(UNLISTED)
        print("PASS wrong main default with intact final guard: no Direct fallback", flush=True)
        cip("route", "replace", "default", "dev", "wgprobe", "src", "10.99.0.2")
        # The learned set belongs to the namespace, not to the resolver process.
        resolver.terminate()
        resolver.wait(timeout=5)
        require(app("dig", "+short", "+time=1", "+tries=1", "@127.0.0.1",
                    "lost.direct.test", "A", check=False).returncode != 0,
                "DNS still responding after owned resolver stop")
        allow(DYNAMIC)
        allow(UNLISTED, "10.99.0.2")
        print("PASS DNS process loss retains known Direct policy and VPN default", flush=True)
        # Execute host boundary checks before the independent availability
        # experiment so a failed route seed cannot mask these results.
        host_scope_faults(wan, source, index)
        # Withdraw broad transit but keep the actual VPN transport exception.
        host_rules(source, index, False, vpn_transport=True, static=False)
        deny(DYNAMIC)
        deny(STATIC)
        allow(UNLISTED, "10.99.0.2")
        print("PASS scoped host transit revoked: only pinned VPN transport remains", flush=True)
        host_rules(source, index, True, vpn_transport=True)
        default_link_fault(wan, source)
        host_rules(source, index, False, vpn_transport=True)
        # Remove the test-only WG interfaces before handing back to vopono.
        cip("link", "del", "wgprobe")
        run("ip", "-n", peer, "link", "del", "wgprobe")

    def local_rules(wan, source):
        ns(client, "nft", "-f", "-", data=f"""
table inet direct_probe {{
    set learned {{ type ipv4_addr; size 64; }}
    chain output {{
        type filter hook output priority 50; policy drop;
        oifname "lo" accept
        oifname "{wan}" ip daddr {STATIC} ip saddr {source} accept
        oifname "{wan}" ip daddr @learned ip saddr {source} accept
    }}
}}
""")

    print("C06 L0 actual vopono Direct probe (synthetic uplink only)", flush=True)
    for command in [("uname", "-r"), ("vopono", "--version"), ("nft", "--version")]:
        result = run(*command)
        print((result.stdout or result.stderr).splitlines()[0], flush=True)
    with tempfile.TemporaryDirectory(prefix="vr-direct-") as tmp:
        directory = Path(tmp)
        # The unprivileged vopono guardian may read the stop sentinel.
        os.chown(directory, user.pw_uid, user.pw_gid)
        try:
            # Create the complete private config/lock parent as the actual user.
            # The daemon writes its lock through a dropped-UID helper; a root-owned
            # intermediate directory on a fresh guest prevents it from starting.
            run("runuser", "-u", user.pw_name, "--", "mkdir", "-p", "-m", "0700",
                str(Path(user.pw_dir) / ".config/vopono/locks"))
            run("ip", "netns", "add", peer)
            peer_created = True
            run("ip", "link", "add", uplink, "type", "veth", "peer", "name",
                "exit0", "netns", peer)
            run("ip", "addr", "add", HOST_ADDR + "/30", "dev", uplink)
            run("ip", "link", "set", uplink, "up")
            run("ip", "-n", peer, "link", "set", "lo", "up")
            run("ip", "-n", peer, "addr", "add", PEER_ADDR + "/30", "dev", "exit0")
            run("ip", "-n", peer, "link", "set", "exit0", "up")
            for target in (STATIC, DYNAMIC, UNLISTED):
                run("ip", "-n", peer, "addr", "add", target + "/32", "dev", "lo")
                run("ip", "route", "add", target + "/32", "via", PEER_ADDR, "dev", uplink)
                routes.append(target)
                proc, log = start("receiver-" + target.rsplit(".", 1)[1],
                                  ["ip", "netns", "exec", peer, sys.executable,
                                   "-u", "-c", PEER, target, "DIRECT", "keepalive"])
                ready(proc, log)
            rules = ["table inet receive {"]
            for target in (STATIC, DYNAMIC, UNLISTED):
                rules.append("counter p" + target.rsplit(".", 1)[1] + " {}")
            rules.extend(["counter p11_vpn {}", "counter p11_direct {}"])
            rules.append("chain input { type filter hook input priority filter; policy accept;")
            rules.extend([f"ip daddr {DYNAMIC} ip saddr 10.99.0.2 meta l4proto {{ tcp, udp }} counter name p11_vpn",
                          f"ip daddr {DYNAMIC} ip saddr {HOST_ADDR} meta l4proto {{ tcp, udp }} counter name p11_direct"])
            for target in (STATIC, DYNAMIC, UNLISTED):
                rules.append(f"ip daddr {target} meta l4proto {{ tcp, udp }} counter name p"
                             + target.rsplit(".", 1)[1])
            rules += ["}", "}"]
            ns(peer, "nft", "-f", "-", data="\n".join(rules))
            # A dedicated guest only: no other forwarding is required.
            run("nft", "-f", "-", data=f"""
table inet {table} {{
    counter host_reject {{}}
    chain forward {{ type filter hook forward priority 50; policy drop; }}
    chain input {{ type filter hook input priority 50; policy accept; }}
}}
""")
            host_guard = True
            guardian = ("from pathlib import Path; import sys,time; "
                        "p=Path(sys.argv[1]); (p/'ready').touch(); "
                        "deadline=time.monotonic()+180; "
                        "\nwhile not (p/'stop').exists() and time.monotonic()<deadline: time.sleep(.1)")
            vopono, log = start("vopono", [
                "runuser", "-u", user.pw_name, "--", "vopono", "exec",
                "--interface", uplink, "--firewall", "nftables", "--disable-ipv6",
                "--custom-netns-name", base_client, "--provider", "None", "--no-killswitch",
                shlex.join([sys.executable, "-c", guardian, tmp])])
            deadline = time.monotonic() + 25
            while not (directory / "ready").exists():
                require(vopono.poll() is None, "vopono exited before readiness")
                require(time.monotonic() < deadline, "vopono readiness timeout")
                time.sleep(0.1)
            default = json.loads(cip("-j", "-4", "route", "show", "default").stdout)
            require(len(default) == 1, "unexpected vopono default route")
            wan, gateway = default[0]["dev"], default[0]["gateway"]
            addresses = json.loads(cip("-j", "-4", "addr", "show", "dev", wan).stdout)
            source = addresses[0]["addr_info"][0]["local"]
            link = json.loads(cip("-j", "link", "show", "dev", wan).stdout)[0]
            host_index = link["link_index"]
            host_link = next(x for x in json.loads(run("ip", "-j", "link").stdout)
                             if x["ifindex"] == host_index)
            print("native WAN", wan, source, gateway, "host", host_link["ifname"], flush=True)
            print(run("nft", "list", "table", "inet", "vopono_nat").stdout, flush=True)
            run("nft", "add", "rule", "inet", table, "input", "iif", str(host_index), "counter", "drop")
            local_rules(wan, source)
            host_rules(source, host_index, False)
            allow(STATIC)
            deny(UNLISTED)
            print("PASS static Direct through vopono WAN/native NAT; unlisted blocked", flush=True)

            # A local synthetic upstream supplies the response; this probe
            # does not claim production DNS pinning or capability isolation.
            server, _ = start("dns-upstream", ["ip", "netns", "exec", client,
                "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null",
                "--no-resolv", "--no-hosts", "--bind-interfaces", "--pid-file=",
                "--listen-address=127.0.0.2", "--port=1053", "--user=root", "--group=root",
                "--address=/direct.test/" + DYNAMIC])
            resolver, _ = start("dns-client", ["ip", "netns", "exec", client,
                "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null",
                "--no-resolv", "--no-hosts", "--bind-interfaces", "--pid-file=",
                "--listen-address=127.0.0.1", "--user=root", "--group=root",
                "--server=127.0.0.2#1053", "--nftset=/direct.test/4#inet#direct_probe#learned"])
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                require(server.poll() is None and resolver.poll() is None, "DNS process exited")
                answer = app("dig", "+short", "+time=1", "+tries=1", "@127.0.0.1",
                             "direct.test", "A", check=False)
                element = ns(client, "nft", "get", "element", "inet", "direct_probe",
                             "learned", "{", DYNAMIC, "}", check=False)
                if answer.stdout.strip() == DYNAMIC and element.returncode == 0:
                    break
                time.sleep(.2)
            else:
                raise RuntimeError("DNS/nftset did not learn Direct destination")
            deny(DYNAMIC)
            print("PASS learned Direct address still blocked by static host authorization", flush=True)
            host_rules(source, host_index, True)
            allow(DYNAMIC)
            deny(UNLISTED)
            print("PASS delegated synthetic transit with intact namespace guard", flush=True)

            # Prove the trust-boundary limitation, not a proposed production
            # configuration. Only the disposable synthetic receiver can get
            # packets; unrelated guest/external paths remain denied.
            ns(client, "nft", "delete", "table", "inet", "direct_probe")
            allow(UNLISTED)
            print("OBSERVED UNSAFE: missing namespace guard permits unlisted Direct under delegated host transit", flush=True)
            local_rules(wan, source)
            host_rules(source, host_index, False)
            deny(UNLISTED)
            print("PASS static host authorization restored", flush=True)
            pbr_candidate(wan, gateway, source, host_index, resolver)
        except Exception:
            for command in (("ip", "netns", "list"), ("ip", "-j", "link"),
                            ("nft", "list", "ruleset"),
                            ("journalctl", "-u", "vopono-daemon.service", "-n", "80", "--no-pager")):
                result = run(*command, check=False)
                print(result.stdout + result.stderr, file=sys.stderr)
            for log in logs:
                print(f"--- {log.name} ---", file=sys.stderr)
                print(log.read_text(), file=sys.stderr)
            raise
        finally:
            # Revoke guest transit before releasing the native guardian.
            if host_guard:
                run("nft", "flush", "chain", "inet", table, "forward", check=False)
            for proc in reversed(processes):
                if proc is vopono:
                    continue
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)
            if vopono is not None:
                (directory / "stop").touch()
                try:
                    vopono.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    vopono.terminate()
                    vopono.wait(timeout=5)
                    errors.append("vopono timeout")
                if vopono.returncode:
                    errors.append("vopono exit")
            deadline = time.monotonic() + 10
            while client in run("ip", "netns", "list").stdout and time.monotonic() < deadline:
                time.sleep(.2)
            if client in run("ip", "netns", "list").stdout:
                errors.append("vopono namespace remains")
            for name in ("vopono_nat", "vopono_bridge"):
                if run("nft", "list", "table", "inet", name, check=False).returncode == 0:
                    errors.append(name + " remains")
            for target in reversed(routes):
                run("ip", "route", "del", target + "/32", "via", PEER_ADDR,
                    "dev", uplink, check=False)
            if peer_created:
                run("ip", "netns", "del", peer, check=False)
            if host_guard:
                run("nft", "delete", "table", "inet", table, check=False)
                if run("nft", "list", "table", "inet", table, check=False).returncode == 0:
                    errors.append("owned host firewall table remains")
            remaining = run("ip", "netns", "list").stdout
            if peer in remaining or "vrother" + suffix in remaining:
                errors.append("owned test namespace remains")
            require(not errors, "cleanup incomplete: " + ", ".join(errors))
    print("Direct feasibility probe completed; delegated transit without guard is UNSAFE")


if __name__ == "__main__":
    main()
