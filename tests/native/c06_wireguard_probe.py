#!/usr/bin/env python3
"""Disposable VM only: real WG peers, DNS nftset, PBR and scoped SNAT.
This is a kernel feasibility probe, not the vpn-route runtime or a leak audit.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

TARGET = "203.0.113.10"
PEER = """
import http.server, socketserver, threading, sys
target, label = sys.argv[1:]
class HTTP(http.server.BaseHTTPRequestHandler):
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
    os.umask(0o077)
    suffix = uuid.uuid4().hex[:8]
    client, first, second = [f"vrprobe-{suffix}-{role}" for role in ("c", "a", "b")]
    created = []
    processes = []
    logs = []
    cleanup_errors = []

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

    def count(name):
        out = ns(name, "nft", "-j", "list", "counter", "inet", "probe", "payload")
        counters = [item["counter"]["packets"] for item in
                    json.loads(out.stdout)["nftables"] if "counter" in item]
        require(len(counters) == 1, "expected exactly one receiver counter")
        return counters[0]

    def packet_counts():
        return (count(first), count(second))

    def quiet_counts():
        previous = packet_counts()
        for _ in range(10):
            time.sleep(0.5)
            current = packet_counts()
            if current == previous:
                return current
            previous = current
        raise RuntimeError("receiver traffic did not become quiescent")

    def http():
        return ns(client, "curl", "--noproxy", "*", "-fsS", "--connect-timeout",
                  "3", "--max-time", "5", f"http://{TARGET}:18080").stdout.strip()

    def udp():
        return ns(client, sys.executable, "-c", UDP_CLIENT, TARGET).stdout.strip()

    print("C06 L0 WG probe: synthetic, isolated, no production profiles", flush=True)
    for command in [("uname", "-r"), ("wg", "--version"), ("ip", "-V"),
                    ("nft", "--version"), ("dnsmasq", "--version")]:
        result = run(*command)
        print(result.stdout.splitlines()[0], flush=True)

    with tempfile.TemporaryDirectory(prefix="vpn-route-native-") as tmp:
        directory = Path(tmp)
        try:
            for name in (client, first, second):
                run("ip", "netns", "add", name)
                created.append(name)
                ip(name, "link", "set", "lo", "up")
            for idx, (peer, outer, inner, label) in enumerate([
                    (first, "192.0.2", "10.77.0", "A"),
                    (second, "198.51.100", "10.78.0", "B")]):
                wan = f"wan{idx}"
                wg = f"wg{idx}"
                ip(client, "link", "add", wan, "type", "veth", "peer", "name",
                   "uplink", "netns", peer)
                ip(client, "addr", "add", f"{outer}.2/30", "dev", wan)
                ip(peer, "addr", "add", f"{outer}.1/30", "dev", "uplink")
                ip(client, "link", "set", wan, "up")
                ip(peer, "link", "set", "uplink", "up")
                keys = []
                public = []
                for side in ("client", "peer"):
                    key = run("wg", "genkey").stdout
                    path = directory / f"{side}{idx}.key"
                    path.write_text(key)
                    keys.append(str(path))
                    public.append(run("wg", "pubkey", data=key).stdout.strip())
                ip(client, "link", "add", wg, "type", "wireguard")
                ip(peer, "link", "add", "wg0", "type", "wireguard")
                ns(peer, "wg", "set", "wg0", "private-key", keys[1],
                   "listen-port", "51820", "peer", public[0],
                   "allowed-ips", f"{inner}.2/32")
                ns(client, "wg", "set", wg, "private-key", keys[0], "peer", public[1],
                   "endpoint", f"{outer}.1:51820", "allowed-ips", "0.0.0.0/0")
                ip(client, "addr", "add", f"{inner}.2/30", "dev", wg)
                ip(peer, "addr", "add", f"{inner}.1/30", "dev", "wg0")
                ip(client, "link", "set", wg, "up")
                ip(peer, "link", "set", "wg0", "up")
                ip(peer, "addr", "add", TARGET + "/32", "dev", "lo")
                ns(peer, "nft", "-f", "-", data=f"""
table inet probe {{
    counter payload {{}}
    chain receive {{
        type filter hook input priority filter; policy accept;
        ip daddr {TARGET} meta l4proto {{ tcp, udp }} counter name payload
    }}
}}
""")
                proc, log = start(peer, "receiver-" + label, sys.executable,
                                  "-u", "-c", PEER, TARGET, label)
                wait_ready(proc, log)

            ip(client, "route", "add", "default", "dev", "wg0", "src", "10.77.0.2")
            ip(client, "route", "add", "default", "dev", "wg1", "src", "10.78.0.2",
               "table", "100")
            ip(client, "rule", "add", "pref", "100", "fwmark", "0x66", "lookup", "100")
            ip(client, "rule", "add", "pref", "101", "fwmark", "0x66", "prohibit")
            ns(client, "nft", "-f", "-", data="""
table inet probe {
    set learned { type ipv4_addr; size 128; }
    chain classify {
        type route hook output priority mangle; policy accept;
        ip daddr @learned meta mark set 0x66
    }
    chain translate {
        type nat hook postrouting priority srcnat; policy accept;
        ip daddr @learned oifname "wg1" snat ip to 10.78.0.2
    }
    chain final {
        type filter hook postrouting priority 110; policy accept;
        ip daddr @learned oifname != "wg1" drop
        ip daddr @learned ip saddr != 10.78.0.2 drop
    }
}
""")
            before = quiet_counts()
            require(http() == "A:10.77.0.2", "default TCP receiver/source mismatch")
            require(udp() == "A:10.77.0.2", "default UDP receiver/source mismatch")
            default = quiet_counts()
            require(default[0] > before[0] and default[1] == before[1],
                    "default receiver counters mismatch")
            print("PASS default WG: TCP/UDP receiver A, source 10.77.0.2", default)

            # Two real dnsmasq processes, upstream reachable through WG0.
            # Root is intentional for this feasibility probe only; production
            # DNS capabilities/drop and failure lifecycle are separate tests.
            upstream, _ = start(first, "dns-upstream", "dnsmasq", "--keep-in-foreground",
                                "--no-resolv", "--no-hosts", "--bind-interfaces", "--pid-file=",
                                "--listen-address=10.77.0.1", "--user=root", "--group=root",
                                "--address=/route.test/" + TARGET)
            resolver, _ = start(client, "dns-client", "dnsmasq", "--keep-in-foreground",
                                "--no-resolv", "--no-hosts", "--bind-interfaces", "--pid-file=",
                                "--listen-address=127.0.0.1", "--user=root", "--group=root",
                                "--server=10.77.0.1",
                                "--nftset=/route.test/4#inet#probe#learned")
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
            before = quiet_counts()
            require(http() == "B:10.78.0.2", "dynamic TCP receiver/source mismatch")
            require(udp() == "B:10.78.0.2", "dynamic UDP receiver/source mismatch")
            dynamic = quiet_counts()
            require(dynamic[0] == before[0] and dynamic[1] > before[1],
                    "dynamic receiver counters mismatch")
            print("PASS dynamic WG: TCP/UDP receiver B, source 10.78.0.2", dynamic)

            ip(client, "route", "del", "default", "table", "100")
            before = quiet_counts()
            failed = ns(client, "curl", "--noproxy", "*", "-fsS", "--connect-timeout",
                        "2", "--max-time", "4", f"http://{TARGET}:18080", check=False)
            require(failed.returncode != 0, "TCP unexpectedly succeeded after route removal")
            failed = ns(client, sys.executable, "-c", UDP_CLIENT, TARGET, check=False)
            require(failed.returncode != 0, "UDP unexpectedly succeeded after route removal")
            require(quiet_counts() == before, "receiver observed payload after route removal")
            print("PASS selected route removal: TCP/UDP fail, neither receiver sees payload")
        except Exception:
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
            for name in reversed(created):
                result = run("ip", "netns", "del", name, check=False)
                if result.returncode:
                    cleanup_errors.append(name)
            remaining = run("ip", "netns", "list").stdout
            if any(name in remaining for name in created) or cleanup_errors:
                raise RuntimeError("owned namespace cleanup failed")
    print("PASS owned process/namespace cleanup")
    print("C06 WG feasibility probe PASS (not full native acceptance)")


if __name__ == "__main__":
    main()
