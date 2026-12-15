#!/usr/bin/env python3
"""Disposable guest: real vopono WAN/NAT and independent host authorization.
No real uplink, VPN profile, or production permission is used.
"""
import json
import os
from pathlib import Path
import pwd
import shlex
import subprocess
import sys
import tempfile
import time
import uuid

from c06_wireguard_probe import PEER, UDP_CLIENT, require, run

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

    def app(*args, **kw):
        # Exercise as an ordinary app without capability to change routing.
        return ns(client, "setpriv", "--reuid", str(user.pw_uid), "--regid",
                  str(user.pw_gid), "--clear-groups", "--bounding-set=-all",
                  "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
                  *args, **kw)

    def tcp(target, check=True):
        return app("curl", "--noproxy", "*", "-fsS", "--connect-timeout", "2",
                   "--max-time", "4", f"http://{target}:18080", check=check)

    def udp(target, check=True):
        return app(sys.executable, "-c", UDP_CLIENT, target, check=check)

    def count(target):
        out = ns(peer, "nft", "-j", "list", "counter", "inet", "receive",
                 "p" + target.rsplit(".", 1)[1])
        return next(x["counter"]["packets"] for x in json.loads(out.stdout)["nftables"]
                    if "counter" in x)

    def quiet_count(target):
        old = count(target)
        for _ in range(10):
            time.sleep(0.5)
            new = count(target)
            if old == new:
                return new
            old = new
        raise RuntimeError("receiver did not become quiet")

    def allow(target):
        before = quiet_count(target)
        require(tcp(target).stdout.strip() == "DIRECT:" + HOST_ADDR,
                "TCP remote source mismatch (native vopono NAT required)")
        require(udp(target).stdout.strip() == "DIRECT:" + HOST_ADDR,
                "UDP remote source mismatch (native vopono NAT required)")
        require(quiet_count(target) > before, "no receiver packets")

    def deny(target):
        before = quiet_count(target)
        require(tcp(target, check=False).returncode != 0, "unexpected TCP success")
        require(udp(target, check=False).returncode != 0, "unexpected UDP success")
        require(quiet_count(target) == before, "unexpected receiver packets")

    def host_rules(source, index, delegated):
        # Test-only host policy. The delegated variant is confined to a veth
        # ending in the synthetic receiver. Never apply it to a real uplink.
        dest = "" if delegated else "ip daddr " + STATIC
        run("nft", "-f", "-", data=f"""
flush chain inet {table} forward
add rule inet {table} forward iif {index} ct status dnat drop
add rule inet {table} forward iif {index} oifname "{uplink}" ip saddr {source} {dest} counter accept
add rule inet {table} forward iifname "{uplink}" oif {index} ip daddr {source} ct state established,related counter accept
""")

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
                                   "-u", "-c", PEER, target, "DIRECT"])
                ready(proc, log)
            rules = ["table inet receive {"]
            for target in (STATIC, DYNAMIC, UNLISTED):
                rules.append("counter p" + target.rsplit(".", 1)[1] + " {}")
            rules.append("chain input { type filter hook input priority filter; policy accept;")
            for target in (STATIC, DYNAMIC, UNLISTED):
                rules.append(f"ip daddr {target} meta l4proto {{ tcp, udp }} counter name p"
                             + target.rsplit(".", 1)[1])
            rules += ["}", "}"]
            ns(peer, "nft", "-f", "-", data="\n".join(rules))
            # A dedicated guest only: no other forwarding is required.
            run("nft", "-f", "-", data=f"""
table inet {table} {{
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
            run("nft", "add", "rule", "inet", table, "input", "iif", str(host_index), "drop")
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
            require(not errors, "cleanup incomplete: " + ", ".join(errors))
    print("Direct feasibility probe completed; delegated transit without guard is UNSAFE")


if __name__ == "__main__":
    main()
