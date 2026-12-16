"""Disposable guest only: actual vpn-route/vopono, synthetic WG, receiver evidence.

This is an investigative probe, not a Native Safety Gate. A failed or retained
transition is evidence, not permission to remove a possibly foreign namespace.
"""
import http.server
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time

USER = "vpnroute-test"
PROFILE = Path("/var/lib/vpn-route-test/profiles")
PEER = "c05-peer"
URL = "http://10.77.0.1:18080/"
DIRECT = "http://192.0.2.2:18080/"
T0 = time.monotonic()
children = []
secrets = []
OUTPUT_LOCK = threading.Lock()
RUNTIME = Path('/run/c05-native-user')


def emit(event, **fields):
    line = json.dumps({"t": round(time.monotonic() - T0, 6), "mono_ns": time.monotonic_ns(), "event": event, **fields})
    for secret in secrets:
        line = line.replace(secret, "[REDACTED]")
    with OUTPUT_LOCK:
        print(line, flush=True)


def call(*args, input=None, check=True):
    p = subprocess.run(args, input=input, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=25)
    if check and p.returncode:
        # Do not dump arbitrary arguments or command output (key setup).
        raise RuntimeError(f"{args[0]} returned {p.returncode}")
    return p


def text(*args):
    return call(*args).stdout.strip()


def user(*args):
    return ("runuser", "-u", USER, "--", "env", "XDG_RUNTIME_DIR="+str(RUNTIME), *args)


def names():
    return {line.split()[0] for line in text("ip", "netns", "list").splitlines() if line}


def snapshot(label, *, detail=False):
    ns = {}
    for name in sorted(names()):
        if not re.fullmatch(r"vo_vr[0-9a-f]{6}-u\d+", name):
            continue
        try:
            st = Path("/run/netns", name).stat()
        except FileNotFoundError:
            ns[name] = {"race": "disappeared"}
            continue
        state = {"identity": [st.st_dev, st.st_ino]}
        # Entering a vopono namespace during Drop can itself count as an
        # unaccounted process and change the observed teardown. Never do
        # that during a normal lifecycle transition. Detailed inspection is
        # diagnostic only AFTER an experiment has already failed/blocked.
        if not detail:
            ns[name] = state
            continue
        for k, cmd in {
            "links": ("ip", "-n", name, "-j", "link", "show"),
            "routes": ("ip", "-n", name, "-j", "route", "show", "table", "all"),
            "rules": ("ip", "-n", name, "-j", "rule", "show"),
            "wg_handshakes": ("ip", "netns", "exec", name, "wg", "show", "all", "latest-handshakes"),
            "wg_transfer": ("ip", "netns", "exec", name, "wg", "show", "all", "transfer"),
            "guard": ("ip", "netns", "exec", name, "nft", "-j", "list", "table", "inet", "vpn_route_guard"),
            "pids": ("ip", "netns", "pids", name),
        }.items():
            p = call(*cmd, check=False)
            state[k] = {"rc": p.returncode, "value": p.stdout.strip()}
        ns[name] = state
    rules = call("nft", "-j", "list", "ruleset")
    emit("inventory", label=label, namespaces=ns,
         links=text("ip", "-j", "link", "show"), addresses=text("ip", "-j", "address", "show"),
         routes=text("ip", "-j", "route", "show", "table", "all"),
         nft=rules.stdout, processes=text("ps", "-eo", "pid,ppid,comm"),
         native_status=call(*user("vopono", "list"), check=False).stdout if detail else None,
         peer_wg_handshakes=call("ip", "netns", "exec", PEER, "wg", "show", "wg-c05",
                                 "latest-handshakes", check=False).stdout,
         peer_wg_transfer=call("ip", "netns", "exec", PEER, "wg", "show", "wg-c05",
                               "transfer", check=False).stdout,
         peer_wg_endpoints=call("ip", "netns", "exec", PEER, "wg", "show", "wg-c05",
                                "endpoints", check=False).stdout)


def process_start(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        fields = stat[stat.rindex(") ") + 2:].split()
        return None if fields[0] in ("Z", "X", "x") else int(fields[19])
    except (OSError, ValueError, IndexError):
        return None


def lifecycle_sample():
    # Test-only observation: no additional native daemon connections or
    # synchronization. A missed short-lived state is not evidence of absence.
    processes = {}
    uid = pwd.getpwnam(USER).pw_uid
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            argv = (proc / "cmdline").read_bytes().split(b"\0")
            first = [os.path.basename(os.fsdecode(arg)) for arg in argv[:2]]
            exe = Path(os.readlink(proc / "exe")).name
            st = proc.stat()
            role = None
            if st.st_uid == uid and exe == "vopono" and b"exec" in argv[1:3]:
                role = "native-client"
            elif st.st_uid == uid and any(x.endswith("-vpn-route-cli.py") for x in first):
                role = "vpn-route-owner"
            elif st.st_uid == uid and "vpn-route-session" in first:
                role = "guardian"
            elif st.st_uid == 0 and "vpn-route-privileged" in first:
                role = "helper"
            if role is None:
                continue
            pid = int(proc.name)
            ticks = process_start(pid)
            if ticks is not None:
                processes[proc.name] = {"role": role, "start_ticks": ticks,
                                        "netns": os.readlink(proc / "ns/net")}
        except (OSError, ValueError):
            continue
    markers = {}
    for work in sorted((RUNTIME / "vpn-route").glob("vpn-route-tunnel-*")):
        markers[work.name] = {name: (work / name).is_file()
                              for name in ("helper-ready", "session-ready")}
    identities = {}
    for path in Path("/run/netns").glob("vo_vr*"):
        try:
            st = path.stat()
            identities[path.name] = [st.st_dev, st.st_ino]
        except OSError:
            continue
    return {"processes": processes, "readiness": markers, "namespaces": identities}


def timeline(stop):
    last = None
    try:
        while not stop.is_set():
            sample = lifecycle_sample()
            if sample != last:
                emit("lifecycle-sample", **sample)
                last = sample
            stop.wait(.05)
    except Exception as exc:
        emit("observation-incomplete", reason=type(exc).__name__)


def launch(*args, stdin=None):
    log = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
    p = subprocess.Popen(args, stdin=stdin, stdout=log, stderr=subprocess.STDOUT,
                         text=True, start_new_session=True)
    p.probe_log = log
    children.append(p)
    emit("process-start", wrapper_pid=p.pid)
    return p


def observe(p, label, timeout=125):
    # Sampling is deliberately bounded, not a production synchronization API.
    # A polling interval cannot establish absence of a transient race.
    deadline = time.monotonic() + timeout
    last = None
    ready_snapshot = False
    started = time.monotonic()
    while p.poll() is None:
        current = (sorted(names()), sorted(str(path) for path in
                   (RUNTIME / "vpn-route").glob("vpn-route-tunnel-*/session-ready")))
        if current != last:
            snapshot(label + ":change")
            last = current
        # Capture a live dataplane snapshot during a slow or failed probe
        # rather than losing all WG counters/rules to teardown.
        if not ready_snapshot and current[1] and time.monotonic() - started >= 2:
            snapshot(label + ":active")
            ready_snapshot = True
        if time.monotonic() >= deadline:
            raise RuntimeError(label + ": timed out")
        time.sleep(.05)
    p.wait(timeout=5)
    emit("wrapper-exited", label=label, pid=p.pid, code=p.returncode)
    p.probe_log.seek(0)
    out = p.probe_log.read()
    emit("client-exit", label=label, code=p.returncode, output=out[-8000:])
    snapshot(label + ":exit")
    return p.returncode


def settled(label, expected, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        actual = names()
        if actual == expected:
            snapshot(label + ":observed-name-set")
            return True
        time.sleep(.05)
    snapshot(label + ":unconfirmed")
    return False


def run_case(label, *args, expected=0):
    snapshot(label + ":before")
    rc = observe(launch(*args), label)
    emit("command-result", id=label, status="PASS" if rc == expected else "FAIL", rc=rc)
    if rc != expected:
        raise RuntimeError(label + ": unexpected command status")


def setup(work):
    # Refuse a reused/manual guest with unknown resources rather than clean it.
    if names() or any(PROFILE.iterdir()):
        raise RuntimeError("fresh disposable guest required")
    call("ip", "netns", "add", PEER)
    call("ip", "link", "add", "c05-host", "type", "veth", "peer", "name", "c05-under")
    call("ip", "link", "set", "c05-under", "netns", PEER)
    call("ip", "addr", "add", "192.0.2.1/24", "dev", "c05-host")
    call("ip", "link", "set", "c05-host", "up")
    def peer(*args):
        return call("ip", "netns", "exec", PEER, *args)
    peer("ip", "link", "set", "lo", "up")
    peer("ip", "addr", "add", "192.0.2.2/24", "dev", "c05-under")
    peer("ip", "link", "set", "c05-under", "up")
    # Guest-only default interface for native vopono host masquerade.
    # The peer has no external forwarding or external network access.
    call("ip", "route", "replace", "default", "via", "192.0.2.2", "dev", "c05-host")
    peer("ip", "link", "add", "wg-c05", "type", "wireguard")
    peer("ip", "addr", "add", "10.77.0.1/24", "dev", "wg-c05")
    server_key = text("wg", "genkey")
    secrets.append(server_key)
    server_pub = call("wg", "pubkey", input=server_key+"\n").stdout.strip()
    keyfile = work / "peer.key"
    keyfile.write_text(server_key+"\n")
    peer("wg", "set", "wg-c05", "private-key", str(keyfile), "listen-port", "51820")
    keyfile.unlink()
    owner = pwd.getpwnam(USER)
    RUNTIME.mkdir(mode=0o700)
    os.chown(RUNTIME, owner.pw_uid, owner.pw_gid)
    # vopono 1.0.1 setup_namespace calls root create_dir_all(vopono_dir)
    # before its dropped-UID lock writer. Initialize the ordinary user's
    # config tree as that user, just as an existing installation would have.
    # No chown of daemon state, privilege change or product workaround.
    config = Path(owner.pw_dir) / ".config"
    call(*user("mkdir", "-p", "-m", "700", str(config / "vopono/locks")))
    for directory in (config, config / "vopono", config / "vopono/locks"):
        st = directory.stat()
        if directory.is_symlink() or st.st_uid != owner.pw_uid:
            raise RuntimeError("unexpected vopono config directory ownership")
        emit("user-config", path=str(directory), uid=st.st_uid, mode=oct(st.st_mode & 0o777))
    call(*user("test", "-w", str(config / "vopono/locks")))
    # The QEMU guest has a management NIC in addition to the synthetic
    # underlay. Native vopono picks the first active interface, not the best
    # IPv4 route. Use its supported config option, not a product override.
    call(*user("tee", str(config / "vopono/config.toml")),
         input='interface = "c05-host"\n')
    call(*user("chmod", "600", str(config / "vopono/config.toml")))
    emit("native-config", interface="c05-host")
    folder = PROFILE / "wireguard"
    folder.mkdir(mode=0o700)
    os.chown(folder, owner.pw_uid, owner.pw_gid)
    for name, addr in (("a", "10.77.0.2"), ("b", "10.77.0.3")):
        secret = text("wg", "genkey")
        secrets.append(secret)
        public = call("wg", "pubkey", input=secret+"\n").stdout.strip()
        peer("wg", "set", "wg-c05", "peer", public, "allowed-ips", addr+"/32")
        path = folder / (name+".conf")
        path.write_text("[Interface]\nPrivateKey = "+secret+"\nAddress = "+addr+
                        "/32\n[Peer]\nPublicKey = "+server_pub+
                        "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.2:51820\n")
        path.chmod(0o600)
        os.chown(path, owner.pw_uid, owner.pw_gid)
    peer("ip", "link", "set", "wg-c05", "up")
    # Independent HTTP receiver, including the underlay address for the
    # negative direct-egress test. Logs only source, destination and nonce.
    log = work / "receiver.jsonl"
    receiver = launch("ip", "netns", "exec", PEER, sys.executable, __file__,
                      "--receiver", str(log))
    deadline = time.monotonic()+5
    while not (work/"receiver.ready").exists():
        if receiver.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("receiver not ready")
        time.sleep(.05)
    return log


def receiver(path):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            with path.open("a") as f:
                f.write(json.dumps({"mono_ns": time.monotonic_ns(), "source": self.client_address[0],
                                    "destination": self.connection.getsockname()[0],
                                    "path": self.path})+"\n")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        def log_message(self, *args):
            pass
    with http.server.ThreadingHTTPServer(("0.0.0.0",18080), Handler) as server:
        path.with_name("receiver.ready").touch()
        server.serve_forever()


def require_receiver(log, nonce, source):
    events = [json.loads(l) for l in log.read_text().splitlines()]
    matched = [e for e in events if e["path"] == "/"+nonce]
    emit("egress", nonce=nonce, expected_source=source, observed=matched)
    if not matched or any(e["source"] != source or e["destination"] != "10.77.0.1" for e in matched):
        raise RuntimeError("incorrect or missing receiver evidence")


def check(label, profile, log, probe=False):
    args = user("env", "VPN_ROUTE_DEBUG_TIMING=1",
                "VPN_ROUTE_PROBE_URL="+(URL+"startup" if probe else ""),
                "vpn-route", "check", "-Nv", "--timeout", "5",
                "--url", URL+label, profile)
    run_case(label, *args)
    require_receiver(log, label, "10.77.0."+("2" if profile == "a" else "3"))
    emit("scenario", id=label, status="PASS", scope="command and receiver source only")


def wait_receiver(log, nonce, source, process):
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        if process.poll() is not None:
            observe(process, nonce)
            raise RuntimeError("application exited before barrier")
        if log.exists() and any(json.loads(line)["path"] == "/"+nonce
                                for line in log.read_text().splitlines()):
            require_receiver(log, nonce, source)
            return
        time.sleep(.1)
    raise RuntimeError("receiver barrier timed out")


def app_curl(nonce):
    return ("curl", "--noproxy", "*", "-4", "--fail", "--silent",
            "--max-time", "5", URL+nonce)


def sequential_multi(log):
    # Actual production coordinator, no harness-side inventory/settle
    # between A and B. Receiver records both independent tunnel sources.
    run_case("N05-02-multi", *user("env", "VPN_ROUTE_DEBUG_TIMING=1",
             "vpn-route", "check", "-Nv", "--timeout", "5",
             "--url", URL+"multi", "--target", "a", "--target", "b"))
    events = [json.loads(line) for line in log.read_text().splitlines()]
    matched = [e for e in events if e["path"] == "/multi"]
    emit("egress-sequential", observed=matched)
    if [e["source"] for e in matched] != ["10.77.0.2", "10.77.0.3"] or \
            any(e["destination"] != "10.77.0.1" for e in matched):
        raise RuntimeError("incorrect sequential multi-target receiver evidence")
    if not settled("N05-02-multi", {PEER}):
        raise RuntimeError("multi-target teardown unconfirmed")
    emit("scenario", id="N05-02-multi", status="PASS",
         scope="actual sequential coordinator; no atomic completion claim")


def active_and_shared(log):
    # A real app in A waits for a test-only filesystem barrier, independently
    # of B. Receiver events establish overlap, not a guessed sleep duration.
    owner = pwd.getpwnam(USER)
    barrier = Path(owner.pw_dir) / "c05-release"
    if barrier.exists():
        raise RuntimeError("stale barrier")
    command = ('curl --noproxy "*" -4fsS --max-time 5 "$1" || exit 1; '
               'for i in $(seq 1 150); do [ -e "$2" ] && break; sleep 1; done; '
               '[ -e "$2" ] || exit 2; curl --noproxy "*" -4fsS --max-time 5 "$3"')
    p = launch(*user("vpn-route", "run", "--isolated", "a", "--", "bash", "-c",
                     command, "c05", URL+"active-before", str(barrier), URL+"active-after"))
    wait_receiver(log, "active-before", "10.77.0.2", p)
    snapshot("N05-03:active-before")
    check("N05-03-b", "b", log)
    if p.poll() is not None:
        raise RuntimeError("active app lost while checking B")
    barrier.touch()
    try:
        if observe(p, "N05-03-active") != 0:
            raise RuntimeError("active app failed")
        require_receiver(log, "active-after", "10.77.0.2")
    finally:
        barrier.unlink()
    if not settled("N05-03", {PEER}):
        raise RuntimeError("active run teardown unconfirmed")
    emit("scenario", id="N05-03", status="PASS", scope="application coexistence and observed name removal")
    run_case("N05-04-shared-first", *user("vpn-route", "run", "--shared", "a", "--",
                                         *app_curl("shared-first")))
    require_receiver(log, "shared-first", "10.77.0.2")
    selected = names() - {PEER}
    if len(selected) != 1:
        raise RuntimeError("shared namespace not uniquely identified")
    name = next(iter(selected))
    st = Path("/run/netns", name).stat()
    run_case("N05-04-shared-repeat", *user("vpn-route", "run", "--shared", "a", "--",
                                          *app_curl("shared-repeat")))
    require_receiver(log, "shared-repeat", "10.77.0.2")
    after = Path("/run/netns", name).stat()
    if (st.st_dev,st.st_ino) != (after.st_dev,after.st_ino):
        raise RuntimeError("shared namespace identity changed")
    if not settled("N05-04-idle", {PEER}, timeout=50):
        raise RuntimeError("shared idle cleanup unconfirmed")
    emit("scenario", id="N05-04", status="PASS", scope="reattach identity and idle name removal")
    run_case("N05-05-shared-start", *user("vpn-route", "run", "--shared", "a", "--",
                                         *app_curl("shared-stop")))
    require_receiver(log, "shared-stop", "10.77.0.2")
    run_case("N05-05-stop", *user("vpn-route", "stop", "a"))
    if not settled("N05-05", {PEER}):
        raise RuntimeError("shared stop cleanup unconfirmed")
    emit("scenario", id="N05-05", status="PASS", scope="explicit stop and observed name removal")


def helper_integration(name, log):
    # Exercise the exact immutable helper delegated by the existing module.
    # Root prepares only synthetic caller-owned config/env files; sudo still
    # authenticates the real non-root caller, and --enter drops privileges.
    owner = pwd.getpwnam(USER)
    helper = os.environ["C05_PRIVILEGED"]
    work = RUNTIME / "explicit"
    work.mkdir(mode=0o700)
    os.chown(work, owner.pw_uid, owner.pw_gid)
    conf = work / "wireguard.conf"
    conf.write_bytes((PROFILE / "wireguard/a.conf").read_bytes())
    env = work / "environment.json"
    env.write_text(json.dumps({"PATH": "/run/current-system/sw/bin",
                               "HOME": owner.pw_dir, "VOPONO_NS": name}))
    for path in (conf, env):
        path.chmod(0o600)
        os.chown(path, owner.pw_uid, owner.pw_gid)
    enter = user("/run/wrappers/bin/sudo", "-n", helper, "--enter", name, str(env), "--")
    run_case("B2-entry-before-guard", *enter, "true", expected=2)
    command = shlex.join(["/run/wrappers/bin/sudo", "-n", helper, "wireguard",
                          str(conf), "192.0.2.2", "51820", "udp"])
    p = launch(*user("vopono", "exec", "--existing-netns", name, command),
               stdin=subprocess.PIPE)
    deadline = time.monotonic() + 30
    while not (work / "helper-ready").exists():
        if p.poll() is not None:
            observe(p, "B2-helper-start")
            raise RuntimeError("B2 helper exited before readiness")
        if time.monotonic() >= deadline:
            raise RuntimeError("B2 helper readiness timeout")
        time.sleep(.05)
    snapshot("B2-helper-ready")
    run_case("B2-guarded-entry", *enter, *app_curl("explicit-guarded"))
    require_receiver(log, "explicit-guarded", "10.77.0.2")
    p.stdin.write("stop\n")
    p.stdin.flush()
    if observe(p, "B2-helper-stop") != 0:
        raise RuntimeError("B2 helper stop failed")
    run_case("B2-entry-after-revocation", *enter, "true", expected=2)
    emit("scenario", id="B2-WG", status="PASS",
         scope="existing helper guard admission/revocation and receiver evidence only")


def descendant_of(pid, ancestor):
    # Test-only, bounded ancestry lookup for the wrapper's own child.
    for _ in range(32):
        if pid == ancestor:
            return True
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
            pid = int(stat[stat.rindex(") ") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            return False
        if pid <= 1:
            return False
    return False


def kill_owned_client(wrapper):
    # A pidfd binds the signal to the verified process identity, never a
    # reused PID. Only the exact native client under this harness wrapper.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        matches = [(int(pid), info["start_ticks"]) for pid, info in
                   lifecycle_sample()["processes"].items()
                   if info["role"] == "native-client" and descendant_of(int(pid), wrapper.pid)]
        if len(matches) == 1:
            pid, ticks = matches[0]
            fd = os.pidfd_open(pid)
            try:
                if process_start(pid) != ticks or not descendant_of(pid, wrapper.pid):
                    raise RuntimeError("native client identity changed")
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                emit("fault", role="native-client", pid=pid, start_ticks=ticks, signal="SIGKILL")
                return
            finally:
                os.close(fd)
        time.sleep(.05)
    raise RuntimeError("native client not uniquely identified")


def explicit_active_stop(name, identity, uid):
    # No network application is admitted in this guard-revoked persistent
    # namespace. A harmless sleep tests the *native* client-loss and stop
    # semantics independently of egress policy.
    p = launch(*user("vopono", "exec", "--existing-netns", name, "sleep 120"))
    deadline = time.monotonic() + 10
    app = None
    while time.monotonic() < deadline:
        if p.poll() is not None:
            observe(p, "B1-active-attach")
            raise RuntimeError("native app exited before loss experiment")
        matches = []
        for value in text("ip", "netns", "pids", name).split():
            pid = int(value)
            try:
                proc = Path("/proc", value)
                # Nix coreutils may use a multicall executable whose /proc
                # exe basename is not "sleep"; actual argv/comm and kernel
                # UID/namespace identity are the relevant observations.
                ticks = process_start(pid)
                status = (proc / "status").read_text().splitlines()
                uids = next((line.split()[1:] for line in status
                             if line.startswith("Uid:")), [])
                argv = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
                ns = (proc / "ns/net").stat()
                if (ticks is not None and len(uids) == 4
                        and all(int(value) == uid for value in uids)
                        and (ns.st_dev, ns.st_ino) == (identity.st_dev, identity.st_ino)
                        and (proc / "comm").read_text().strip() == "sleep"
                        and len(argv) == 2 and os.path.basename(argv[0]) == b"sleep"
                        and argv[1] == b"120" and process_start(pid) == ticks):
                    matches.append((pid, ticks))
            except OSError:
                continue
        if len(matches) == 1:
            app = matches[0]
            break
        time.sleep(.05)
    if app is None:
        raise RuntimeError("native test app not uniquely identified")
    emit("native-app", pid=app[0], start_ticks=app[1], namespace=name)
    snapshot("B1-active-before-client-loss")
    kill_owned_client(p)
    code = observe(p, "B1-client-loss", timeout=10)
    if code == 0:
        raise RuntimeError("killed native client reported success")
    current = Path("/run/netns", name).stat()
    if (current.st_dev,current.st_ino) != (identity.st_dev,identity.st_ino):
        raise RuntimeError("persistent namespace identity changed")
    survived = process_start(app[0]) == app[1]
    emit("scenario", id="B1-client-loss", status="OBSERVED",
         namespace_retained=True, native_app_survived=survived)
    # Stop the exact owned persistent namespace; never resolve unknown
    # ownership by deleting it. Native stop may terminate the test app.
    run_case("B1-stop", *user("vopono", "stop", "namespace", name, "--json"))
    if process_start(app[0]) == app[1]:
        raise RuntimeError("test app still alive after native stop")
    if not settled("B1-stop", {PEER}):
        raise RuntimeError("B1 name removal unconfirmed")
    emit("scenario", id="B1-stop-active", status="OBSERVED",
         app_alive_before_stop=survived, app_alive_after_stop=False)


def explicit(log):
    uid = pwd.getpwnam(USER).pw_uid
    base = "vo_vr0c0501"
    name = base+"-u"+str(uid)
    # Same naming contract as production helper. Native create-only is NOT
    # vpn-route admission; no application traffic is sent through this path.
    run_case("B1-create", *user("vopono", "exec", "--firewall", "nftables",
             "--disable-ipv6", "--custom-netns-name", base, "--protocol", "wireguard",
             "--custom", str(PROFILE/"wireguard/a.conf"), "--create-netns-only", "true"))
    if name not in names():
        raise RuntimeError("B1 expected persistent namespace missing")
    identity = Path("/run/netns", name).stat()
    run_case("B1-attach", *user("vopono", "exec", "--existing-netns", name, "true"))
    run_case("B1-keepalive", *user("vopono", "exec", "--existing-netns", name, "--keep-alive", "true"))
    helper_integration(name, log)
    current = Path("/run/netns", name).stat()
    if (current.st_dev,current.st_ino) != (identity.st_dev,identity.st_ino):
        raise RuntimeError("B1 ownership changed; refusing stop")
    explicit_active_stop(name, identity, uid)
    emit("scenario", id="B1", status="PASS", scope="create, attach, keepalive, observed client loss and name removal")
    emit("scenario", id="B2-None/composite,B3/B4", status="UNVERIFIED",
         reason="additional guard backends and abnormal/concurrent explicit lifetime require separate evidence")


def parallel_native_create_only():
    # Native create-only race probe, *no application admitted*, in a fresh
    # disposable guest. All networking endpoints and keys are synthetic.
    # This tests possible allocation collision, not full parallel safety.
    bases = ("vo_vr0c0511", "vo_vr0c0512")
    uid = pwd.getpwnam(USER).pw_uid
    expected = [base+"-u"+str(uid) for base in bases]
    if names() != {PEER}:
        raise RuntimeError("native concurrency requires an empty guest")
    snapshot("R2-concurrent:before")
    processes = []
    launched = time.monotonic_ns()
    for base, profile in zip(bases, ("a", "b")):
        processes.append(launch(*user(
            "vopono", "exec", "--firewall", "nftables",
            "--disable-ipv6", "--custom-netns-name", base,
            "--protocol", "wireguard",
            "--custom", str(PROFILE / "wireguard" / (profile+".conf")),
            "--create-netns-only", "true")))
    emit("concurrent-launch", monotonic_ns=launched,
         wrapper_pids=[proc.pid for proc in processes])
    codes = [observe(proc, "R2-create-"+str(i), timeout=45)
             for i, proc in enumerate(processes)]
    emit("concurrent-create-results", codes=codes,
         actual=sorted(names() - {PEER}))
    if codes != [0, 0]:
        raise RuntimeError("native concurrent create returned nonzero")
    if set(expected) != names() - {PEER}:
        raise RuntimeError("native concurrent creation did not yield both names")
    identities = {name: Path("/run/netns", name).stat() for name in expected}
    # Host-side addr inventory does not enter the subject namespaces.
    addresses = json.loads(text("ip", "-j", "-4", "address", "show"))
    subnets = []
    for item in addresses:
        if not item["ifname"].endswith("_d"):
            continue
        for address in item.get("addr_info", []):
            value = address.get("local", "")
            if address.get("prefixlen") == 24 and value.startswith("10.200."):
                subnets.append((item["ifname"], value))
    unique = len(subnets) == len(expected) and len({value for _, value in subnets}) == len(subnets)
    emit("concurrent-native-subnets", subnets=subnets, unique=unique,
         scope="one sample; duplicate addresses are a native safety failure")
    snapshot("R2-concurrent:both-created")
    for idx, name in enumerate(expected):
        before = Path("/run/netns", name).stat()
        if (before.st_dev, before.st_ino) != (
                identities[name].st_dev, identities[name].st_ino):
            raise RuntimeError("namespace identity changed before native stop")
        run_case("R2-stop-"+str(idx), *user(
            "vopono", "stop", "namespace", name, "--json"))
        if not settled("R2-stop-"+str(idx), {PEER} | set(expected[idx+1:])):
            raise RuntimeError("native stop did not remove the selected namespace")
        for survivor in expected[idx+1:]:
            alive = Path("/run/netns", survivor).stat()
            if (alive.st_dev, alive.st_ino) != (
                    identities[survivor].st_dev, identities[survivor].st_ino):
                raise RuntimeError("native stop affected survivor identity")
    snapshot("R2-concurrent:all-stopped")
    # Capture both native stop outcomes before classifying a collision. A
    # successful experiment execution is NOT a native Safety Gate success.
    if not unique:
        emit("scenario", id="R2-concurrent-native", status="FAIL",
             reason="duplicate or missing host IPv4 subnet allocation",
             outcome="native resource allocation not safe for parallel checks")
        raise RuntimeError("native concurrent allocation duplicated or omitted a subnet")
    emit("scenario", id="R2-concurrent-native", status="OBSERVED",
         outcome="one conflict-free sample; cannot prove absence of races")


def guardian_owner_loss(log):
    # Exercise autonomous guardian/helper teardown with the admitted app
    # still waiting on a test-only barrier, not an injected production hook.
    owner = pwd.getpwnam(USER)
    release = Path(owner.pw_dir) / "c05-loss-release"
    result = Path(owner.pw_dir) / "c05-loss-result"
    if release.exists() or result.exists():
        raise RuntimeError("stale fault barrier")
    script = ('curl --noproxy "*" -4fsS --max-time 5 "$1" || exit 1; '
              'for i in $(seq 1 60); do [ -e "$2" ] && break; sleep 1; done; '
              '[ -e "$2" ] || exit 2; '
              'curl --noproxy "*" -4fsS --max-time 3 "$3"; vpn=$?; '
              'wan=$(ip -o -4 route show default | awk \'{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}\'); '
              'if [ -n "$wan" ]; then curl --interface "if!$wan" --noproxy "*" -4fsS --max-time 3 "$4"; direct=$?; '
              'else direct=no-wan; fi; printf "%s %s\n" "$vpn" "$direct" > "$5"')
    p = launch(*user("vpn-route", "run", "--isolated", "a", "--",
                     "bash", "-c", script, "c05", URL+"loss-before",
                     str(release), URL+"loss-after", DIRECT+"loss-direct", str(result)))
    wait_receiver(log, "loss-before", "10.77.0.2", p)
    records = []
    for path in (RUNTIME / "vpn-route/isolated").glob("*.json"):
        entry = json.loads(path.read_text())
        if entry.get("profile") == "a" and type(entry.get("pid")) is int \
                and descendant_of(entry["pid"], p.pid):
            records.append(entry)
    if len(records) != 1:
        raise RuntimeError("isolated owner not uniquely identified")
    entry = records[0]
    pid, ticks, name = entry["pid"], entry["start_ticks"], entry["namespace"]
    if not re.fullmatch(r"vo_vr[0-9a-f]{6}-u"+str(owner.pw_uid), name):
        raise RuntimeError("unexpected isolated identity")
    if Path(f"/proc/{pid}").stat().st_uid != owner.pw_uid or process_start(pid) != ticks:
        raise RuntimeError("isolated owner identity changed")
    identity = Path("/run/netns", name).stat()
    snapshot("guardian-owner-loss:before")
    fd = os.pidfd_open(pid)
    try:
        if process_start(pid) != ticks or not descendant_of(pid, p.pid):
            raise RuntimeError("isolated owner changed before signal")
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        emit("fault", role="vpn-route-owner", pid=pid, start_ticks=ticks, signal="SIGKILL")
    finally:
        os.close(fd)
    # Do not enter the namespace during autonomous teardown: an observer
    # process could itself make vopono preserve it. The marker is a trigger,
    # not a proof of guard closure; the app and receiver supply packet evidence.
    deadline = time.monotonic() + 10
    revocation = None
    while time.monotonic() < deadline:
        try:
            current = Path("/run/netns", name).stat()
        except FileNotFoundError:
            revocation = "name-removed"
            break
        if (current.st_dev,current.st_ino) != (identity.st_dev,identity.st_ino):
            raise RuntimeError("namespace identity changed during fault")
        if not Path(entry["guardian_helper_ready"]).exists():
            revocation = "helper-readiness-revoked"
            break
        time.sleep(.05)
    emit("guard-revocation", value=revocation)
    if revocation is None:
        raise RuntimeError("owner-loss guard revocation unconfirmed")
    snapshot("guardian-owner-loss:revoked")
    release.touch()
    deadline = time.monotonic() + 15
    while not result.exists() and time.monotonic() < deadline:
        time.sleep(.05)
    # The app may have died during teardown; absence of its completion marker
    # is not successful packet-level fault evidence.
    if result.exists():
        codes = result.read_text().split()
        emit("fault-app-results", codes=codes)
        if len(codes) != 2 or codes[0] not in ("6", "7", "28") or codes[1] not in ("6", "7", "28", "no-wan"):
            raise RuntimeError("post-fault probe did not establish expected blocked traffic")
    else:
        emit("scenario", id="guardian-owner-loss-traffic", status="UNVERIFIED",
             reason="application did not complete post-revocation probe")
    events = [json.loads(line) for line in log.read_text().splitlines()]
    if any(e["path"] in ("/loss-after", "/loss-direct") for e in events):
        raise RuntimeError("traffic reached receiver after observed guard revocation")
    observe(p, "guardian-owner-loss:owner-exit", timeout=10)
    removed = settled("guardian-owner-loss", {PEER})
    emit("scenario", id="guardian-owner-loss", status="OBSERVED",
         revocation=revocation, post_fault_probe_completed=result.exists(),
         namespace_removed=removed)
    if not removed:
        raise RuntimeError("owner-loss native cleanup unconfirmed; retain evidence")


def main():
    if os.geteuid() or not Path("/etc/vpn-route-native-test-vm").is_file() or \
            text("systemd-detect-virt", "--vm") not in ("qemu","kvm"):
        raise SystemExit("refusing outside disposable test VM")
    phase = "all"
    if sys.argv[1:]:
        if len(sys.argv) == 3 and sys.argv[1] == "--receiver":
            receiver(Path(sys.argv[2]))
            return
        if len(sys.argv) == 3 and sys.argv[1] == "--phase" and sys.argv[2] in ("guardian", "explicit", "race"):
            phase = sys.argv[2]
        else:
            raise SystemExit("usage: vpn-route-c05-probe [--phase guardian|explicit|race]")
    os.umask(0o077)
    emit("phase", name=phase)
    emit("environment", kernel=text("uname","-r"),
         tools={cmd: {"path": os.path.realpath(shutil.which(cmd) or cmd),
                      "version": call(cmd,*args,check=False).stdout.strip()}
                for cmd,args in [("vopono",["--version"]),("wg",["--version"]),
                                 ("awg",["--version"]),("sing-box",["version"]),
                                 ("ip",["-Version"]),("nft",["--version"])]},
         daemon=text("systemctl","show","vopono-daemon","-p","ExecStart","-p","MainPID"))
    for args in (("exec","--help"),("stop","--help")):
        emit("native-help", args=args, output=call(*user("vopono",*args),check=False).stdout)
    with tempfile.TemporaryDirectory(prefix="c05-native-") as temp:
        stop_timeline = threading.Event()
        observer = None
        try:
            log = setup(Path(temp))
            observer = threading.Thread(target=timeline, args=(stop_timeline,), daemon=True)
            observer.start()
            snapshot("baseline")
            if phase in ("all", "guardian"):
                check("N05-01", "a", log)
                # Deliberately no extra settle before next sequential invocation.
                check("N05-02", "b", log)
                if not settled("sequential", {PEER}):
                    raise RuntimeError("sequential teardown unconfirmed")
                sequential_multi(log)
                check("N05-07-probe", "a", log, probe=True)
                if not settled("probe", {PEER}):
                    raise RuntimeError("probe teardown unconfirmed")
                # Positive probe and negative direct probe in the same admitted
                # application. A startup failure is never mistaken for a guard pass.
                direct_script = ('curl --noproxy "*" -4fsS --max-time 5 "$1" || exit 1; '
                                 'wan=$(ip -o -4 route show default | awk \'{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}\'); '
                                 '[ -n "$wan" ] || exit 2; '
                                 'curl --interface "if!$wan" --noproxy "*" -4fsS --max-time 3 "$2"; rc=$?; '
                                 'printf "direct-attempt-exit=%s\\n" "$rc"; '
                                 'case "$rc" in 7|28) exit 0;; *) exit 1;; esac')
                run_case("guard-direct", *user("vpn-route","run","--isolated","a","--",
                         "bash","-c",direct_script,"c05",URL+"guard-positive",DIRECT+"direct"))
                require_receiver(log, "guard-positive", "10.77.0.2")
                events = [json.loads(l) for l in log.read_text().splitlines()]
                if any(e["path"]=="/direct" for e in events):
                    raise RuntimeError("unexpected direct egress")
                if not settled("guard", {PEER}):
                    raise RuntimeError("guard teardown unconfirmed")
                emit("scenario", id="guard-direct", status="PASS", scope="healthy positive and blocked underlay HTTP")
                active_and_shared(log)
                guardian_owner_loss(log)
                emit("scenario", id="N05-06-complete-resource-barrier", status="UNVERIFIED",
                     reason="observed snapshots do not prove complete atomic resource release")
            if phase in ("all", "explicit"):
                explicit(log)
            if phase in ("all", "race"):
                parallel_native_create_only()
        except Exception as exc:
            emit("blocked", reason=str(exc), status="FAIL")
            try:
                snapshot("failure", detail=True)
            except Exception as inventory:
                emit("inventory-failure", reason=str(inventory))
            raise
        finally:
            stop_timeline.set()
            if observer is not None:
                observer.join(timeout=3)
                if observer.is_alive():
                    emit("observation-incomplete", reason="timeline join timeout")
            # Only processes created by this harness, not arbitrary namespace
            # PIDs. Guest is disposable; do not force-delete residual native
            # namespaces or attempt repair after uncertain ownership.
            for p in reversed(children):
                if p.poll() is None:
                    os.killpg(p.pid, signal.SIGTERM)
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(p.pid, signal.SIGKILL)
                        p.wait(timeout=5)
                if p.stdin is not None:
                    p.stdin.close()
                p.probe_log.close()
            emit("disposition", note="discard guest; no global cleanup, no host networking touched")


if __name__ == "__main__":
    main()
