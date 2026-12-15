#!/usr/bin/env python3
"""Disposable VM only: real WG/AWG/sing-box peers, DNS nftset, PBR and scoped SNAT.
This is a kernel feasibility probe, not the vpn-route runtime or a leak audit.
"""
import argparse
import json
import os
import select
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

TARGET = "203.0.113.10"
THIRD_TARGET = "203.0.113.11"
PEER = """
import http.server, socketserver, threading, sys
target, label = sys.argv[1:3]
class HTTP(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1" if len(sys.argv) > 3 else "HTTP/1.0"
    def do_GET(self):
        body = (label + ":" + self.client_address[0]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto((label + ":" + self.client_address[0]).encode(), self.client_address)
tcp = http.server.ThreadingHTTPServer((target, 18080), HTTP)
udp = socketserver.ThreadingUDPServer((target, 18081), UDP)
threading.Thread(target=udp.serve_forever, daemon=True).start()
print("READY", flush=True)
tcp.serve_forever()
"""
UDP_CLIENT = """
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.sendto(b"probe", (sys.argv[1], 18081))
    print(sock.recvfrom(1024)[0].decode())
"""
FLOW_CLIENT = """
import http.client, json, socket, sys
target = sys.argv[1]
tcp = http.client.HTTPConnection(target, 18080, timeout=2)
tcp.connect()
original = tcp.sock
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(2)
udp.connect((target, 18081))
for line in sys.stdin:
    if line.strip() == "stop":
        break
    result = {"tcp": None, "udp": None}
    try:
        assert tcp.sock is original
        tcp.request("GET", "/")
        response = tcp.getresponse()
        result["tcp"] = response.read().decode()
        assert tcp.sock is original
    except (OSError, http.client.HTTPException):
        pass
    try:
        udp.send(b"persistent")
        result["udp"] = udp.recv(1024).decode()
    except OSError:
        pass
    print(json.dumps(result), flush=True)
tcp.close()
udp.close()
"""


def run(*args, data=None, check=True, timeout=15):
    result = subprocess.run(args, input=data, text=True, capture_output=True,
                            timeout=timeout)
    if check and result.returncode:
        # Never pass actual user profiles or keys into this fixture.
        raise RuntimeError(f"{args[0]} {args[1:]}: {result.stderr.strip()}")
    return result


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    require(os.geteuid() == 0, "run as root inside the disposable VM")
    require(Path("/etc/vpn-route-native-test-vm").is_file(), "missing test VM marker")
    require(run("systemd-detect-virt", "--vm", check=False).stdout.strip() in
            {"qemu", "kvm"}, "QEMU/KVM guest required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("wg", "awg", "proxy", "wg-proxy",
                                               "proxy-wg", "awg-proxy", "proxy-awg", "proxy3"),
                        default="wg")
    parser.add_argument("--active-flows", action="store_true")
    args = parser.parse_args()
    mode = args.backend
    require(not args.active_flows or mode == "wg", "active-flow probe currently WG only")
    backends = ["proxy"] * 3 if mode == "proxy3" else (mode.split("-") if "-" in mode else [mode, mode])
    kind = mode.upper()
    os.umask(0o077)
    suffix = uuid.uuid4().hex[:8]
    client = f"vrprobe-{suffix}-client"
    peers = [f"vrprobe-{suffix}-{i}" for i in range(len(backends))]
    first = peers[0]
    outer_prefixes = ("192.0.2", "198.51.100", "203.0.113")
    targets = [TARGET, THIRD_TARGET] if mode == "proxy3" else [TARGET]
    created = []
    processes = []
    logs = []
    cleanup_errors = []
    # AWG userspace UAPI sockets are filesystem-global, not netns-local.
    client_ifaces = [f"ac{suffix}{i}" if backend == "awg" else
                     f"vrpx{i}" if backend == "proxy" else f"wg{i}"
                     for i, backend in enumerate(backends)]
    # Match the product's current system-stack TUN allocation. The remote
    # application sees the proxy server's source, not the client TUN address.
    client_sources = [f"198.18.0.{1 + i * 4}" if backend == "proxy" else
                      f"10.{77 + i}.0.2" for i, backend in enumerate(backends)]
    receiver_sources = [outer + ".1" if backend == "proxy" else client_sources[i]
                        for i, (outer, backend) in enumerate(zip(
                            outer_prefixes, backends))]
    awg_sockets = []

    def ns(name, *args, **kwargs):
        return run("ip", "netns", "exec", name, *args, **kwargs)

    def ip(name, *args):
        return run("ip", "-n", name, *args)

    def start(name, label, *args):
        log = directory / (label + ".log")
        with log.open("w") as stream:
            proc = subprocess.Popen(["ip", "netns", "exec", name, *args],
                                    stdout=stream, stderr=subprocess.STDOUT)
        processes.append(proc)
        logs.append(log)
        return proc, log

    def wait_ready(proc, log):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            require(proc.poll() is None, f"{log.name} exited before readiness")
            if "READY" in log.read_text():
                return
            time.sleep(0.1)
        raise RuntimeError(f"{log.name}: readiness timeout")

    def create_tunnel(name, iface, backend):
        if backend == "wg":
            ip(name, "link", "add", iface, "type", "wireguard")
            return
        socket = Path("/var/run/amneziawg") / (iface + ".sock")
        require(not socket.exists() and not socket.is_symlink(),
                "unexpected existing AWG UAPI path")
        awg_sockets.append(socket)
        proc, _ = start(name, "backend-" + iface, "amneziawg-go",
                        "--foreground", iface)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(proc.poll() is None, "AWG process exited before readiness")
            if run("ip", "-n", name, "link", "show", "dev", iface,
                   check=False).returncode == 0 and ns(
                    name, "awg", "show", iface, "endpoints", check=False).returncode == 0:
                return
            time.sleep(0.1)
        raise RuntimeError("AWG interface/UAPI readiness timeout")

    def start_box(name, label, config, iface=None):
        path = directory / (label + ".json")
        path.write_text(json.dumps(config))
        ns(name, "sing-box", "check", "-c", str(path))
        proc, log = start(name, label, "sing-box", "--disable-color", "run", "-c", str(path))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(proc.poll() is None, f"{label} exited before readiness")
            if ("sing-box started (" in log.read_text() and
                    (iface is None or run("ip", "-n", name, "link", "show",
                                         "dev", iface, check=False).returncode == 0)):
                return
            time.sleep(0.1)
        raise RuntimeError(f"{label}: native start event/interface not ready")

    def create_proxy(peer, idx, wan, iface, outer, inner):
        # Both ends are actual sing-box processes, using synthetic SS
        # credentials and the same client TUN shape as the runtime.
        auth = {"method": "aes-128-gcm", "password": uuid.uuid4().hex}
        ip(peer, "addr", "add", inner + ".1/32", "dev", "lo")
        start_box(peer, f"proxy-server-{idx}", {
            "log": {"level": "info", "timestamp": True},
            "inbounds": [{"type": "shadowsocks", "tag": "server",
                          "listen": outer + ".1", "listen_port": 51820, **auth}],
            "outbounds": [{"type": "direct", "tag": "exit",
                           "inet4_bind_address": outer + ".1"}],
            "route": {"final": "exit"},
        })
        start_box(client, f"proxy-client-{idx}", {
            "log": {"level": "info", "timestamp": True},
            "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": iface,
                          "address": [client_sources[idx] + "/30"], "mtu": 1500,
                          "stack": "system", "auto_route": False,
                          "auto_redirect": False, "strict_route": False}],
            "outbounds": [{"type": "shadowsocks", "tag": "tunnel",
                           "server": outer + ".1", "server_port": 51820, **auth}],
            "route": {"final": "tunnel", "default_interface": wan},
        }, iface)

    def count(name):
        out = ns(name, "nft", "-j", "list", "counter", "inet", "probe", "payload")
        counters = [item["counter"]["packets"] for item in
                    json.loads(out.stdout)["nftables"] if "counter" in item]
        require(len(counters) == 1, "expected exactly one receiver counter")
        return counters[0]

    def packet_counts():
        return tuple(count(peer) for peer in peers)

    def quiet_counts():
        previous = packet_counts()
        for _ in range(10):
            time.sleep(0.5)
            current = packet_counts()
            if current == previous:
                return current
            previous = current
        raise RuntimeError("receiver traffic did not become quiescent")

    def start_flows(expected):
        log = directory / ("active-" + uuid.uuid4().hex[:6] + ".log")
        with log.open("w") as stream:
            proc = subprocess.Popen(["ip", "netns", "exec", client, sys.executable,
                                    "-u", "-c", FLOW_CLIENT, TARGET],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=stream, text=True)
        processes.append(proc)
        logs.append(log)
        result = sample_flows(proc)
        require(result == {"tcp": expected, "udp": expected},
                "initial active connections did not reach expected peer")
        return proc

    def sample_flows(proc):
        require(proc.poll() is None, "active flow client exited")
        proc.stdin.write("sample\n")
        proc.stdin.flush()
        require(bool(select.select([proc.stdout], [], [], 8)[0]), "active flow sample timeout")
        return json.loads(proc.stdout.readline())

    def changed_flows(proc, old_index, expected):
        before = quiet_counts()
        result = sample_flows(proc)
        after = quiet_counts()
        require(after[old_index] == before[old_index], "old peer received packets after reclassification")
        require(all(value is None or value == expected for value in result.values()),
                "active flow response from wrong peer/source")
        print("PASS active flow reclassification", result, before, after, flush=True)
        proc.stdin.write("stop\n")
        proc.stdin.flush()
        proc.wait(timeout=5)
        require(proc.returncode == 0, "active flow client failed")
        proc.stdin.close()
        proc.stdout.close()

    def http(target=TARGET):
        return ns(client, "curl", "--noproxy", "*", "-fsS", "--connect-timeout",
                  "3", "--max-time", "5", f"http://{target}:18080").stdout.strip()

    def udp(target=TARGET):
        return ns(client, sys.executable, "-c", UDP_CLIENT, target).stdout.strip()

    print(f"C06 L0 {kind} probe: synthetic, isolated, no production profiles", flush=True)
    commands = [("uname", "-r"), ("ip", "-V"), ("nft", "--version"),
                ("dnsmasq", "--version")]
    for backend in dict.fromkeys(backends):
        if backend == "proxy":
            commands.append(("sing-box", "version"))
        else:
            commands.append((backend, "--version"))
            if backend == "awg":
                commands.append(("amneziawg-go", "--version"))
    for command in commands:
        result = run(*command)
        print((result.stdout or result.stderr).splitlines()[0], flush=True)

    with tempfile.TemporaryDirectory(prefix="vpn-route-native-") as tmp:
        directory = Path(tmp)
        try:
            for name in (client, *peers):
                run("ip", "netns", "add", name)
                created.append(name)
                ip(name, "link", "set", "lo", "up")
            for idx, peer in enumerate(peers):
                outer, inner, label = outer_prefixes[idx], f"10.{77 + idx}.0", "ABC"[idx]
                backend = backends[idx]
                wan = f"wan{idx}"
                wg = client_ifaces[idx]
                peer_iface = f"ap{suffix}{idx}" if backend == "awg" else "wg0"
                ip(client, "link", "add", wan, "type", "veth", "peer", "name",
                   "uplink", "netns", peer)
                ip(client, "addr", "add", f"{outer}.2/30", "dev", wan)
                ip(peer, "addr", "add", f"{outer}.1/30", "dev", "uplink")
                ip(client, "link", "set", wan, "up")
                ip(peer, "link", "set", "uplink", "up")
                if backend == "proxy":
                    create_proxy(peer, idx, wan, wg, outer, inner)
                else:
                    keys = []
                    public = []
                    for side in ("client", "peer"):
                        key = run(backend, "genkey").stdout
                        path = directory / f"{side}{idx}.key"
                        path.write_text(key)
                        keys.append(str(path))
                        public.append(run(backend, "pubkey", data=key).stdout.strip())
                    create_tunnel(client, wg, backend)
                    create_tunnel(peer, peer_iface, backend)
                    # Non-default AWG headers and junk packets, identical on both
                    # peers; synthetic fixture, not user/provider configuration.
                    extra = ("jc", "2", "jmin", "32", "jmax", "64",
                             "s1", "16", "s2", "32", "h1", "101",
                             "h2", "102", "h3", "103", "h4", "104") if backend == "awg" else ()
                    ns(peer, backend, "set", peer_iface, "private-key", keys[1],
                       "listen-port", "51820", *extra, "peer", public[0],
                       "allowed-ips", f"{inner}.2/32")
                    ns(client, backend, "set", wg, "private-key", keys[0], *extra,
                       "peer", public[1], "endpoint", f"{outer}.1:51820",
                       "allowed-ips", "0.0.0.0/0")
                    ip(client, "addr", "add", f"{inner}.2/30", "dev", wg)
                    ip(peer, "addr", "add", f"{inner}.1/30", "dev", peer_iface)
                    ip(client, "link", "set", wg, "up")
                    ip(peer, "link", "set", peer_iface, "up")
                for target in targets:
                    ip(peer, "addr", "add", target + "/32", "dev", "lo")
                ns(peer, "nft", "-f", "-", data=f"""
table inet probe {{
    counter payload {{}}
    chain receive {{
        type filter hook input priority filter; policy accept;
        ip daddr {{ {", ".join(targets)} }} meta l4proto {{ tcp, udp }} counter name payload
    }}
}}
""")
                for target in targets:
                    proc, log = start(peer, "receiver-" + label + "-" + target, sys.executable,
                                      "-u", "-c", PEER, target, label,
                                      *(["keepalive"] if args.active_flows else []))
                    wait_ready(proc, log)

            ip(client, "route", "add", "default", "dev", client_ifaces[0], "src", client_sources[0])
            # One independent native table and terminal rule for each learned direction.
            sets, classify, translate, final = [], [], [], []
            for idx in range(1, len(backends)):
                set_name = "learned" if idx == 1 else "learned_third"
                mark = hex(0x65 + idx)
                table_id = str(99 + idx)
                priority = 100 + 2 * (idx - 1)
                iface, source = json.dumps(client_ifaces[idx]), client_sources[idx]
                ip(client, "route", "add", "default", "dev", client_ifaces[idx],
                   "src", source, "table", table_id)
                ip(client, "rule", "add", "pref", str(priority), "fwmark", mark, "lookup", table_id)
                ip(client, "rule", "add", "pref", str(priority + 1), "fwmark", mark, "prohibit")
                sets.append(f"set {set_name} {{ type ipv4_addr; size 128; }}")
                classify.append(f"ip daddr @{set_name} meta mark set {mark}")
                translate.append(f"ip daddr @{set_name} oifname {iface} snat ip to {source}")
                final.extend([f"ip daddr @{set_name} oifname != {iface} drop",
                              f"ip daddr @{set_name} ip saddr != {source} drop"])
            if args.active_flows:
                # Also enforce the default direction on the test destination;
                # the reverse transition must not reuse the old SNAT source.
                final.extend([f"ip daddr {TARGET} ip daddr != @learned oifname != {json.dumps(client_ifaces[0])} drop",
                              f"ip daddr {TARGET} ip daddr != @learned ip saddr != {client_sources[0]} drop"])
            rules = ["table inet probe {", *sets]
            for name, hook, statements in (
                    ("classify", "type route hook output priority mangle", classify),
                    ("translate", "type nat hook postrouting priority srcnat", translate),
                    ("final", "type filter hook postrouting priority 110", final)):
                rules.extend([f"chain {name} {{ {hook}; policy accept;",
                              *(statement + ";" for statement in statements), "}"])
            ns(client, "nft", "-f", "-", data="\n".join(rules + ["}"]))
            before = quiet_counts()
            require(http() == f"A:{receiver_sources[0]}", "default TCP receiver/source mismatch")
            require(udp() == f"A:{receiver_sources[0]}", "default UDP receiver/source mismatch")
            default = quiet_counts()
            require(default[0] > before[0] and default[1:] == before[1:],
                    "default receiver counters mismatch")
            print(f"PASS default {kind}: TCP/UDP receiver A, source {receiver_sources[0]}", default)

            active = start_flows("A:10.77.0.2") if args.active_flows else None

            # Two real dnsmasq processes, upstream reachable through the default direction.
            # Root is intentional for this feasibility probe only; production
            # DNS capabilities/drop and failure lifecycle are separate tests.
            upstream, _ = start(first, "dns-upstream", "dnsmasq", "--keep-in-foreground",
                                "--no-resolv", "--no-hosts", "--bind-interfaces", "--pid-file=",
                                "--listen-address=10.77.0.1", "--user=root", "--group=root",
                                "--address=/route.test/" + TARGET,
                                *(["--address=/third.test/" + THIRD_TARGET] if mode == "proxy3" else []))
            resolver, _ = start(client, "dns-client", "dnsmasq", "--keep-in-foreground",
                                "--no-resolv", "--no-hosts", "--bind-interfaces", "--pid-file=",
                                "--listen-address=127.0.0.1", "--user=root", "--group=root",
                                "--server=10.77.0.1",
                                "--nftset=/route.test/4#inet#probe#learned",
                                *(["--nftset=/third.test/4#inet#probe#learned_third"] if mode == "proxy3" else []))
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                require(upstream.poll() is None and resolver.poll() is None,
                        "dnsmasq exited")
                answer = ns(client, "dig", "+short", "+time=1", "+tries=1",
                            "@127.0.0.1", "route.test", "A", check=False)
                element = ns(client, "nft", "get", "element", "inet", "probe",
                             "learned", "{", TARGET, "}", check=False)
                if answer.returncode == 0 and answer.stdout.strip() == TARGET and element.returncode == 0:
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("DNS response / native nftset discovery not observed")
            print("PASS native DNS response and learned nftset element")
            if active is not None:
                changed_flows(active, 0, "B:10.78.0.2")
            before = quiet_counts()
            require(http() == f"B:{receiver_sources[1]}", "dynamic TCP receiver/source mismatch")
            require(udp() == f"B:{receiver_sources[1]}", "dynamic UDP receiver/source mismatch")
            dynamic = quiet_counts()
            require(dynamic[0] == before[0] and dynamic[1] > before[1]
                    and dynamic[2:] == before[2:],
                    "dynamic receiver counters mismatch")
            print(f"PASS dynamic {kind}: TCP/UDP receiver B, source {receiver_sources[1]}", dynamic)

            if args.active_flows:
                active = start_flows("B:10.78.0.2")
                ns(client, "nft", "delete", "element", "inet", "probe", "learned", "{", TARGET, "}")
                changed_flows(active, 1, "A:10.77.0.2")
                require(http() == "A:10.77.0.2" and udp() == "A:10.77.0.2",
                        "new flows failed after reverse reclassification")
                ns(client, "nft", "add", "element", "inet", "probe", "learned", "{", TARGET, "}")
            if mode == "proxy3":
                answer = ns(client, "dig", "+short", "+time=2", "+tries=2",
                            "@127.0.0.1", "third.test", "A")
                require(answer.stdout.strip() == THIRD_TARGET, "third DNS answer mismatch")
                ns(client, "nft", "get", "element", "inet", "probe",
                   "learned_third", "{", THIRD_TARGET, "}")
                before = quiet_counts()
                require(http(THIRD_TARGET) == f"C:{receiver_sources[2]}",
                        "third TCP receiver/source mismatch")
                require(udp(THIRD_TARGET) == f"C:{receiver_sources[2]}",
                        "third UDP receiver/source mismatch")
                after = quiet_counts()
                require(after[:2] == before[:2] and after[2] > before[2],
                        "third receiver counters mismatch")
                print("PASS third simultaneous proxy direction", after)
            ip(client, "route", "del", "default", "table", "100")
            before = quiet_counts()
            failed = ns(client, "curl", "--noproxy", "*", "-fsS", "--connect-timeout",
                        "2", "--max-time", "4", f"http://{TARGET}:18080", check=False)
            require(failed.returncode != 0, "TCP unexpectedly succeeded after route removal")
            failed = ns(client, sys.executable, "-c", UDP_CLIENT, TARGET, check=False)
            require(failed.returncode != 0, "UDP unexpectedly succeeded after route removal")
            require(quiet_counts() == before, "receiver observed payload after route removal")
            print("PASS selected route removal: TCP/UDP fail, no receiver sees payload")
            if mode == "proxy3":
                before = quiet_counts()
                require(http(THIRD_TARGET) == f"C:{receiver_sources[2]}" and
                        udp(THIRD_TARGET) == f"C:{receiver_sources[2]}",
                        "unrelated direction failed after route removal")
                after = quiet_counts()
                require(after[:2] == before[:2] and after[2] > before[2],
                        "unrelated direction receiver counters mismatch")
                print("PASS third direction survives second route removal", after)
        except Exception:
            if client in created:
                for command in (("ip", "addr"), ("ip", "rule"), ("ip", "route", "show", "table", "all"),
                                ("nft", "list", "ruleset"), ("ss", "-lntup")):
                    result = ns(client, *command, check=False)
                    print(f"--- client {' '.join(command)} ---", file=sys.stderr)
                    print(result.stdout + result.stderr, file=sys.stderr)
            for log in logs:
                print(f"--- {log.name} ---", file=sys.stderr)
                print(log.read_text(), file=sys.stderr)
            raise
        finally:
            for proc in reversed(processes):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)
            for socket in awg_sockets:
                if socket.exists() or socket.is_symlink():
                    cleanup_errors.append(str(socket))
            for name in reversed(created):
                result = run("ip", "netns", "del", name, check=False)
                if result.returncode:
                    cleanup_errors.append(name)
            remaining = run("ip", "netns", "list").stdout
            if any(name in remaining for name in created) or cleanup_errors:
                raise RuntimeError(f"owned namespace/UAPI cleanup failed: {cleanup_errors}")
    print("PASS owned process/namespace cleanup")
    print(f"C06 {kind} feasibility probe PASS (not full native acceptance)")


if __name__ == "__main__":
    main()
