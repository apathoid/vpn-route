#!/usr/bin/env python3
"""Actual packaged vpn-route CLI / vopono / root helper / guardian, N=3 WG.

Disposable guest with freshly generated WireGuard keys, local veth endpoints,
and independent receiver namespaces. No user/production profiles or uplink.
The CLI is run as the configured unprivileged user, not as test root.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

from c06_wireguard_probe import PEER, require, run

TARGETS = ["203.0.113.12", "203.0.113.10", "203.0.113.11"]
# Host Direct is a separate address absent from every VPN peer's AllowedIPs
# receiver reachability. A VPN path to this target must never be treated as
# evidence of native Host transit.
HOST_TARGET = "203.0.113.42"
LABELS = ["A:10.77.0.2", "B:10.78.0.2", "C:10.79.0.2"]
APP = """
import json, socket, subprocess, sys, urllib.request
targets, domains = json.loads(sys.argv[1]), json.loads(sys.argv[2])
outputs = []
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for target, domain in zip(targets, domains):
    if domain:
        result = subprocess.check_output(
            ['dig', '+short', '@127.0.0.1', domain],
            text=True, timeout=7)
        assert target in result.splitlines(), (domain, result)
    with opener.open('http://' + target + ':18080', timeout=7) as response:
        outputs.append(response.read().decode())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(7)
        sock.sendto(b'native-product', (target, 18081))
        outputs.append(sock.recvfrom(1024)[0].decode())
print('PRODUCT_RESULTS=' + json.dumps(outputs), flush=True)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=(
        "static", "static-host", "dynamic-vpn", "dynamic-host"),
        default="static")
    scenario = parser.parse_args().scenario
    require(os.geteuid() == 0, "root only")
    require(Path("/etc/vpn-route-native-test-vm").is_file(), "not the test VM")
    require(run("systemd-detect-virt", "--vm", check=False).stdout.strip() in
            {"qemu", "kvm"}, "not an approved disposable guest")
    require(not run("ip", "netns", "list").stdout.strip(), "fresh namespace inventory required")
    os.umask(0o077)
    suffix = uuid.uuid4().hex[:6]
    user = pwd.getpwnam("vpnroute-test")
    profile_root = Path("/var/lib/vpn-route-test/profiles")
    require(profile_root.is_dir(), "profile directory not configured")
    roles = ("personal", "work", "extra")
    peers = ["vrps" + suffix + str(i) for i in range(3)]
    uplinks = ["vrup" + suffix + str(i) for i in range(3)]
    prefixes = ("192.0.2", "198.51.100", "203.0.113")
    processes, logs, owned = [], [], []
    host_default_added = False
    host_filter_created = False
    host_forward_created = False

    def ns(name, *args, **kw):
        return run("ip", "netns", "exec", name, *args, **kw)

    def start(name, label, *args, directory):
        log = directory / (label + ".log")
        with log.open("w") as stream:
            proc = subprocess.Popen(["ip", "netns", "exec", name, *args],
                                    stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=subprocess.STDOUT)
        processes.append(proc)
        logs.append(log)
        return proc, log

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=4)

    def ready(proc, log):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            require(proc.poll() is None, "receiver exited: " + log.name)
            if "READY" in log.read_text():
                return
            time.sleep(.1)
        raise RuntimeError("receiver readiness timeout: " + log.name)

    with tempfile.TemporaryDirectory(prefix="c06-product-") as directory_name:
        directory = Path(directory_name)
        wgprofiles = profile_root / "wireguard"
        routes = profile_root / "routes"
        generated = []
        try:
            # The imported runtime requires a pre-existing inet/filter/forward
            # base chain. The disposable VM must reproduce that contract
            # rather than changing the real product to create a global chain.
            forward = run("nft", "-j", "list", "chain", "inet",
                          "filter", "forward", check=False)
            if forward.returncode != 0:
                table = run("nft", "-j", "list", "table", "inet",
                            "filter", check=False)
                if table.returncode != 0:
                    run("nft", "add", "table", "inet", "filter")
                    host_filter_created = True
                run("nft", "-f", "-", data=(
                    "add chain inet filter forward { "
                    "type filter hook forward priority 0; policy drop; }\n"))
                host_forward_created = True
                print("PASS synthetic guest host FORWARD baseline installed", flush=True)
            require(not (routes / "native-c06.json").exists(), "unexpected prior product fixture")
            for item in (wgprofiles, routes):
                if not item.is_dir():
                    item.mkdir(mode=0o700)
                    generated.append(item)
                os.chown(item, user.pw_uid, user.pw_gid)
            for i, peer in enumerate(peers):
                run("ip", "netns", "add", peer)
                owned.append(peer)
                run("ip", "link", "add", uplinks[i], "type", "veth", "peer",
                    "name", "outer", "netns", peer)
                run("ip", "addr", "add", prefixes[i] + ".1/30", "dev", uplinks[i])
                run("ip", "link", "set", uplinks[i], "up")
                run("ip", "-n", peer, "link", "set", "lo", "up")
                run("ip", "-n", peer, "addr", "add", prefixes[i] + ".2/30", "dev", "outer")
                run("ip", "-n", peer, "link", "set", "outer", "up")
                run("ip", "-n", peer, "route", "add", "default", "via", prefixes[i] + ".1")
                for target in TARGETS:
                    run("ip", "-n", peer, "addr", "add", target + "/32", "dev", "lo")
                if i == 0:
                    run("ip", "-n", peer, "addr", "add",
                        HOST_TARGET + "/32", "dev", "lo")
                # Each receiver has a separate tunnel and same target IPs.
                run("ip", "-n", peer, "link", "add", "wg0", "type", "wireguard")
                private = run("wg", "genkey").stdout.strip()
                public = run("wg", "pubkey", data=private + "\n").stdout.strip()
                client_private = run("wg", "genkey").stdout.strip()
                client_public = run("wg", "pubkey", data=client_private + "\n").stdout.strip()
                keyfile = directory / f"peer{i}.key"
                keyfile.write_text(private + "\n")
                keyfile.chmod(0o600)
                ns(peer, "wg", "set", "wg0", "private-key", str(keyfile),
                   "listen-port", str(51820 + i),
                   "peer", client_public, "allowed-ips", f"10.{77 + i}.0.2/32")
                run("ip", "-n", peer, "addr", "add",
                    f"10.{77 + i}.0.1/30", "dev", "wg0")
                run("ip", "-n", peer, "link", "set", "wg0", "up")
                config = wgprofiles / ("native-c06-" + roles[i] + ".conf")
                require(not config.exists(), "unexpected prior WG fixture")
                config.write_text(
                    "[Interface]\n"
                    "PrivateKey = " + client_private + "\n"
                    f"Address = 10.{77 + i}.0.2/30\n\n"
                    "[Peer]\n"
                    "PublicKey = " + public + "\n"
                    "AllowedIPs = 0.0.0.0/0\n"
                    f"Endpoint = {prefixes[i]}.2:{51820 + i}\n")
                config.chmod(0o600)
                os.chown(config, user.pw_uid, user.pw_gid)
                generated.append(config)
                proc, log = start(peer, "receiver-" + str(i), sys.executable,
                                  "-u", "-c", PEER, TARGETS[0], roles[i].upper(),
                                  directory=directory)
                # PEER binds only one target. Start dedicated bound listeners
                # for the other targets with an independent process per target.
                ready(proc, log)
                for t in TARGETS[1:] + ([HOST_TARGET] if i == 0 else []):
                    proc, log = start(peer, f"receiver-{i}-{t.rsplit('.',1)[1]}",
                                      sys.executable, "-u", "-c",
                                      PEER, t, roles[i].upper(), directory=directory)
                    ready(proc, log)
            # Strictly inside the disposable VM. vopono's native Host WAN
            # uses this synthetic default to the first receiver namespace.
            defaults = run("ip", "-4", "route", "show", "default").stdout.strip()
            # NixOS test guests have their own synthetic QEMU/default
            # management route. Do not remove or replace it: a more-specific
            # test prefix and explicit route to host-labelled receiver let
            # the fixture remain isolated and preserve test management.
            print("OBSERVED synthetic guest main default", defaults, flush=True)
            require(all("vrup" not in line for line in defaults.splitlines()),
                    "foreign synthetic host uplink default exists")
            run("ip", "-4", "route", "replace", HOST_TARGET + "/32",
                "via", prefixes[0] + ".2", "dev", uplinks[0])
            host_default_added = True
            if scenario.startswith("dynamic"):
                dns_args = [
                    "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null",
                    "--no-resolv", "--no-hosts", "--bind-interfaces",
                    "--listen-address=10.77.0.1", "--port=53", "--pid-file",
                    "--address=/work.test/" + TARGETS[1],
                    "--address=/extra.test/" + TARGETS[2],
                    "--address=/host.test/" + HOST_TARGET,
                ]
                resolver, resolver_log = start(
                    peers[0], "synthetic-dns", *dns_args, directory=directory)
                time.sleep(0.35)
                require(resolver.poll() is None, "synthetic DNS upstream exited")
            policy = {
                "version": 1,
                "connections": {
                    "personal": "native-c06-personal",
                    "work": "native-c06-work",
                    "extra": "native-c06-extra",
                },
                "routing": {"default": "personal", "rules": [
                    {"via": "work", **({"domains": ["work.test"]}
                                      if scenario.startswith("dynamic")
                                      else {"destinations": [TARGETS[1]]})},
                    {"via": "extra", **({"domains": ["extra.test"]}
                                       if scenario.startswith("dynamic")
                                       else {"destinations": [TARGETS[2]]})},
                ]},
                "dns": {"default_servers": [
                    "10.77.0.1" if scenario.startswith("dynamic") else "1.1.1.1"
                ], "rules": []},
            }
            if scenario.endswith("-host"):
                policy["routing"]["rules"].append(
                    {"via": "@host",
                     **({"domains": ["host.test"]} if scenario == "dynamic-host"
                        else {"destinations": [HOST_TARGET]})})
            test_targets = TARGETS + ([HOST_TARGET] if scenario.endswith("-host") else [])
            domains = [
                "",
                "work.test" if scenario.startswith("dynamic") else "",
                "extra.test" if scenario.startswith("dynamic") else "",
            ] + (["host.test" if scenario == "dynamic-host" else ""]
                 if scenario.endswith("-host") else [])
            policy_path = routes / "native-c06.json"
            policy_path.write_text(json.dumps(policy))
            policy_path.chmod(0o600)
            os.chown(policy_path, user.pw_uid, user.pw_gid)
            generated.append(policy_path)
            home = Path(user.pw_dir)
            run("runuser", "-u", user.pw_name, "--", "mkdir",
                "-p", "-m", "0700", str(home / ".config/vopono/locks"))
            # CI launches this service user without an interactive PAM
            # login, so logind is not required to create /run/user/UID.
            # The normal CLI requires a caller-owned XDG_RUNTIME_DIR.
            runtime = Path("/run") / ("vpn-route-c06-" + suffix)
            require(not runtime.exists(), "unexpected prior runtime directory")
            runtime.mkdir(mode=0o700)
            os.chown(runtime, user.pw_uid, user.pw_gid)
            print("C06 production", scenario, "3-WG test, synthetic endpoints", flush=True)
            invocation = ["runuser", "-u", user.pw_name, "--",
                          "env", "XDG_RUNTIME_DIR=" + str(runtime),
                          "vpn-route", "run", "--isolated", "native-c06",
                          "--", "python3", "-c", APP,
                          json.dumps(test_targets), json.dumps(domains)]
            proc = subprocess.Popen(invocation, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True)
            private_diagnostics = ""
            deadline = time.monotonic() + 165
            while proc.poll() is None and time.monotonic() < deadline:
                # The CLI intentionally redacts privileged errors. This test
                # fixture uses ONLY generated synthetic credentials; capture
                # the owned private log before its TemporaryDirectory closes.
                for path in (runtime / "vpn-route").glob(
                        "vpn-route-tunnel-*/privileged.log"):
                    try:
                        private_diagnostics = path.read_text(errors="replace")[-4500:]
                    except OSError:
                        pass
                time.sleep(0.05)
            if proc.poll() is None:
                proc.terminate()
            stdout, stderr = proc.communicate(timeout=12)
            print("CLI result", proc.returncode, stdout[-3500:],
                  stderr[-3500:], flush=True)
            if proc.returncode:
                print("Synthetic-only private helper diagnostic:",
                      private_diagnostics[-4500:], flush=True)
            require(proc.returncode == 0, "packaged CLI/product static 3-WG failed")
            line = next((x.partition("PRODUCT_RESULTS=")[2] for x in stdout.splitlines()
                         if "PRODUCT_RESULTS=" in x), "")
            responses = json.loads(line)
            expected = []
            for idx in range(3):
                expected += [roles[idx].upper() + ":" + f"10.{77 + idx}.0.2"] * 2
            if scenario.endswith("-host"):
                expected.extend(["PERSONAL:" + prefixes[0] + ".1"] * 2)
            require(responses == expected, "native product wrong tunnel/source: " + str(responses))
            print("PASS actual vpn-route N=3", scenario,
                  "TCP/UDP independent receivers and expected sources", flush=True)
        except Exception:
            for log in logs:
                print("--- " + log.name + " ---\n" + log.read_text()[-4000:],
                      file=sys.stderr)
            raise
        finally:
            for proc in reversed(processes):
                stop(proc)
            for f in reversed(generated):
                if f.is_file():
                    f.unlink(missing_ok=True)
            if host_default_added:
                run("ip", "-4", "route", "del", HOST_TARGET + "/32",
                    "via", prefixes[0] + ".2", "dev", uplinks[0],
                    check=False)
            for name in reversed(owned):
                run("ip", "netns", "del", name, check=False)
            for uplink in uplinks:
                run("ip", "link", "del", uplink, check=False)
            for f in reversed(generated):
                if f.is_dir():
                    try:
                        f.rmdir()
                    except OSError:
                        pass
            if 'runtime' in locals():
                shutil.rmtree(runtime, ignore_errors=False)
            remaining = run("ip", "netns", "list").stdout
            require(not any(name in remaining for name in owned), "owned namespaces remain")
            if host_filter_created:
                run("nft", "delete", "table", "inet", "filter")
            elif host_forward_created:
                run("nft", "delete", "chain", "inet", "filter", "forward")
    print("PASS product probe resource cleanup")


if __name__ == "__main__":
    main()
