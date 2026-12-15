#!/usr/bin/env python3
"""Observe native dnsmasq nftset privileges and UDP/TCP publication in a VM.

No product privilege changes. A missing learned element is an observed
limitation, not a successful feasibility result.
"""
import grp
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import time
import uuid

from c06_wireguard_probe import require, run

TARGET = "203.0.113.10"
FIELDS = ("Uid:", "Gid:", "Groups:", "CapInh:", "CapPrm:", "CapEff:",
          "CapBnd:", "CapAmb:", "NoNewPrivs:")


def status(pid):
    text = Path(f"/proc/{pid}/status").read_text()
    return " ".join(line.replace("\t", " ") for line in text.splitlines()
                    if line.startswith(FIELDS))


def main():
    require(os.geteuid() == 0, "root inside disposable VM required")
    require(Path("/etc/vpn-route-native-test-vm").is_file(), "test VM marker missing")
    require(run("systemd-detect-virt", "--vm", check=False).stdout.strip()
            in {"qemu", "kvm"}, "QEMU/KVM guest required")
    namespace = "vrdns-" + uuid.uuid4().hex[:8]
    nobody = pwd.getpwuid(65534)
    group = grp.getgrgid(nobody.pw_gid)
    app = pwd.getpwnam("vpnroute-test")
    processes = []
    logs = []
    created = False

    def ns(*args, **kw):
        return run("ip", "netns", "exec", namespace, *args, **kw)

    def start(label, *args):
        log = directory / (label + ".log")
        with log.open("w") as stream:
            process = subprocess.Popen(["ip", "netns", "exec", namespace, *args],
                                       stdout=stream, stderr=subprocess.STDOUT)
        processes.append(process)
        logs.append(log)
        return process

    def stop(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)

    def ordinary(*args, **kw):
        return ns("setpriv", "--reuid", str(app.pw_uid), "--regid", str(app.pw_gid),
                  "--clear-groups", "--bounding-set=-all", "--inh-caps=-all",
                  "--ambient-caps=-all", "--no-new-privs", *args, **kw)

    common = ["dnsmasq", "--conf-file=/dev/null", "--no-resolv", "--no-hosts",
              "--no-poll", "--bind-interfaces", "--pid-file=", "--cache-size=0"]
    print("C06 L0 DNS privilege probe", flush=True)
    print(run("dnsmasq", "--version").stdout, flush=True)
    with tempfile.TemporaryDirectory(prefix="vr-dns-") as tmp:
        directory = Path(tmp)
        try:
            run("ip", "netns", "add", namespace)
            created = True
            run("ip", "-n", namespace, "link", "set", "lo", "up")
            ns("nft", "-f", "-", data="""
table inet probe {
    set learned { type ipv4_addr; size 16; }
}
""")
            upstream = start("upstream", *common, "--keep-in-foreground", "--user=root",
                             "--group=root", "--listen-address=127.0.0.2", "--port=1053",
                             "--address=/probe.test/" + TARGET)
            denied = ordinary("nft", "add", "element", "inet", "probe", "learned",
                              "{", TARGET, "}", check=False)
            require(denied.returncode != 0, "ordinary application can modify nftset")
            info = ordinary(sys.executable, "-c", "print(open('/proc/self/status').read())").stdout
            require("CapEff:\t0000000000000000" in info and
                    "CapBnd:\t0000000000000000" in info, "ordinary app has capabilities")
            print("PASS ordinary app has no effective/bounding capabilities and cannot modify nftset")
            for label, options in (
                ("current-no-daemon", ["--no-daemon"]),
                ("foreground-drop", ["--keep-in-foreground", "--user=" + nobody.pw_name,
                                     "--group=" + group.gr_name]),
            ):
                resolver = start(label, *common, *options, "--listen-address=127.0.0.1",
                                 "--server=127.0.0.2#1053",
                                 "--nftset=/probe.test/4#inet#probe#learned")
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    require(upstream.poll() is None and resolver.poll() is None,
                            f"{label}: DNS process exited")
                    result = ordinary("dig", "+short", "+time=1", "+tries=1",
                                      "@127.0.0.1", "ready.probe.test", "A", check=False)
                    if result.stdout.strip() == TARGET:
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError(label + ": resolver unavailable")
                print(label, "daemon", status(resolver.pid), flush=True)
                for transport in ("udp", "tcp"):
                    ns("nft", "flush", "set", "inet", "probe", "learned")
                    extra = ["+tcp"] if transport == "tcp" else ["+notcp"]
                    result = ordinary("dig", "+short", "+time=2", "+tries=1",
                                      *extra, "@127.0.0.1",
                                      transport + ".probe.test", "A")
                    require(result.stdout.strip() == TARGET, label + ": wrong DNS answer")
                    learned = ns("nft", "get", "element", "inet", "probe", "learned",
                                 "{", TARGET, "}", check=False).returncode == 0
                    print(f"OBSERVED {label} {transport}: answer=PASS nftset="
                          + ("PASS" if learned else "NOT_POPULATED"), flush=True)
                # Hold a real TCP connection open while inspecting native child.
                holder = start(label + "-tcp-holder", sys.executable, "-u", "-c",
                               "import socket,time; s=socket.create_connection(('127.0.0.1',53)); "
                               "print('READY',flush=True); time.sleep(3)")
                deadline = time.monotonic() + 2
                children = []
                while time.monotonic() < deadline and holder.poll() is None:
                    children = Path(f"/proc/{resolver.pid}/task/{resolver.pid}/children").read_text().split()
                    if children:
                        break
                    time.sleep(.05)
                for child in children:
                    try:
                        print(label, "TCP child", status(child), flush=True)
                    except FileNotFoundError:
                        print(label, "TCP child exited before snapshot", flush=True)
                if not children:
                    print(label, "TCP child not observed", flush=True)
                stop(holder)
                stop(resolver)
            print("DNS privilege observations complete (inspect per-mode results)")
        except Exception:
            for log in logs:
                print(f"--- {log.name} ---\n{log.read_text()}", file=sys.stderr)
            raise
        finally:
            for process in reversed(processes):
                stop(process)
            if created:
                run("ip", "netns", "del", namespace)
    print("PASS DNS probe owned cleanup")


if __name__ == "__main__":
    main()
