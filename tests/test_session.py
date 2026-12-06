"""Hold-only guardian: no user application may execute through vopono's PTY."""
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

SCRIPT = (Path(__file__).resolve().parents[1] / "src") / 'session.sh'


class SessionTests(unittest.TestCase):
    def test_stop_child_uses_active_owned_jobs_and_preserves_grace(self):
        source = SCRIPT.with_name("privileged.sh").read_text()
        functions = source[source.index("stop_child() {"):source.index("\ncleanup() {")]
        for case, setup, expected in (
                ("normal", "command sleep 20 & child=$!", "fast"),
                ("completed", "(exit 0) & child=$!; command sleep .1", "fast"),
                ("stopped", "command sleep 20 & child=$!; kill -STOP \"$child\"; command sleep .1", "any"),
                ("job_control_stopped", "set -m; command sleep 20 & child=$!; kill -STOP \"$child\"; command sleep .1", "any"),
                ("delayed", "bash -c 'finish() { sleep .25; touch \"$DONE\"; exit 0; }; trap finish TERM; touch \"$READY\"; while :; do sleep .02; done' & child=$!\n"
                            "while [[ ! -f \"$READY\" ]]; do command sleep .02; done", "delayed"),
                ("ignores_term", "bash -c 'trap \"\" TERM; touch \"$1\"; exec sleep 20' _ \"$READY\" & child=$!\n"
                                 "while [[ ! -f \"$READY\" ]]; do command sleep .02; done", "grace"),
                ("unowned", "child=$$", "unowned")):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                body = functions + "\n" + setup + "\n" + r"""
ticks=0
sleep() { ticks=$((ticks+1)); command sleep "$@"; }
stop_child "$child"
if [[ "$EXPECTED" == unowned ]]; then
  [[ "$ticks" == 0 ]]
else
  if kill -0 "$child" 2>/dev/null; then exit 1; fi
  if [[ "$EXPECTED" == fast ]]; then [[ "$ticks" -lt 30 ]]; fi
  if [[ "$EXPECTED" == grace ]]; then [[ "$ticks" == 30 ]]; fi
  if [[ "$EXPECTED" == delayed ]]; then [[ -f "$DONE" && "$ticks" -lt 30 ]]; fi
fi
"""
                result = subprocess.run(["bash", "-c", "set -euo pipefail\n" + body],
                    env=dict(os.environ, READY=str(Path(tmp)/"ready"), DONE=str(Path(tmp)/"done"), EXPECTED=expected),
                    capture_output=True, text=True, timeout=12)
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))

    def test_stop_child_does_not_signal_other_jobs_and_reports_signal_failure(self):
        source = SCRIPT.with_name("privileged.sh").read_text()
        functions = source[source.index("stop_child() {"):source.index("\ncleanup() {")]
        body = functions + r"""
command sleep 20 & first=$!
command sleep 20 & second=$!
trap 'builtin kill -KILL "$first" "$second" 2>/dev/null || true; wait || true' EXIT
stop_child "$first"
if builtin kill -0 "$first" 2>/dev/null; then exit 1; fi
builtin kill -0 "$second"
# Make the grace period deterministic for the injected signal failure.
sleep() { :; }
kill() { return 1; }
if stop_child "$second"; then exit 2; fi
builtin kill -0 "$second"
"""
        result = subprocess.run(["bash", "-c", "set -euo pipefail\n" + body],
                                capture_output=True, text=True, timeout=6)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("backend process cleanup failed", result.stderr)

    def test_awg_cleanup_distinguishes_absence_from_query_or_delete_failure(self):
        source = SCRIPT.with_name("privileged.sh").read_text()
        functions = source[source.index("stop_child() {"):source.index("\ncleanup() {")]
        body = functions + r"""
mock_ip() {
  if [[ "$*" == "-o link show" ]]; then
    [[ "$CASE" != query_error ]] || return 2
    if [[ "$CASE" == recheck_error && -f "$REMOVED" ]]; then return 2; fi
    if [[ "$CASE" == malformed ]]; then printf 'unexpected output\n'; return 0; fi
    printf '1: lo: <LOOPBACK> mtu 65536\n'
    if [[ "$CASE" != absent && ! -f "$REMOVED" ]]; then
      printf '3: awgabcdef: <UP> mtu 1420\n'
    fi
  elif [[ "$*" == "link del dev awgabcdef" ]]; then
    printf 'delete\n'
    case "$CASE" in
      success) touch "$REMOVED"; return 0;;
      raced|recheck_error) touch "$REMOVED"; return 1;;
      *) return 1;;
    esac
  else
    return 2
  fi
}
VPN_ROUTE_IP=mock_ip
cleanup_awg_interface awgabcdef
cleanup_awg_interface awgabcdef
"""
        for case, status, deletes in (("absent", 0, 0), ("success", 0, 1),
                                       ("raced", 0, 1), ("delete_error", 1, 1),
                                       ("query_error", 1, 0), ("recheck_error", 1, 1),
                                       ("malformed", 1, 0)):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(["bash", "-c", "set -euo pipefail\n" + body],
                    env=dict(os.environ, CASE=case, REMOVED=str(Path(tmp)/"removed")),
                    capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(result.stdout.count("delete"), deletes)
                self.assertEqual("AmneziaWG interface cleanup failed" in result.stderr, bool(status))

    def test_awg_partial_initialization_cleanup_preserves_guard_order(self):
        source = SCRIPT.with_name("privileged.sh").read_text()
        functions = source[source.index("stop_child() {"):source.index("\ntrap cleanup EXIT")]
        body = functions + r"""
guard_installed=true
workdir=/unused
SUDO_UID=1000
sudo_gid=1000
wan_iface=veth0
sing_pid=''
awg_pid=123
awg_iface=awgabcdef
rule_tag=vpn-route:fixture
root_proxy_dir=''
mock_setpriv() { echo revoke >> "$TRACE"; }
mock_nft() { echo drop >> "$TRACE"; }
mock_ip() {
  if [[ "$*" == "-o link show" ]]; then
    echo inventory >> "$TRACE"
    printf '1: lo: <LOOPBACK> mtu 65536\n'
  else
    echo unexpected >&2
    return 1
  fi
}
cleanup_by_tag() { echo forwarding >> "$TRACE"; }
stop_child() { echo child >> "$TRACE"; }
VPN_ROUTE_SETPRIV=mock_setpriv
VPN_ROUTE_NFT=mock_nft
VPN_ROUTE_IP=mock_ip
cleanup
"""
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "trace"
            result = subprocess.run(["bash", "-c", "set -euo pipefail\n" + body],
                                    capture_output=True, text=True, timeout=5,
                                    env=dict(os.environ, TRACE=str(trace)))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(trace.read_text().splitlines(),
                             ["revoke", "drop", "forwarding", "child", "inventory"])

    def test_standalone_cleanup_stage_timing_is_opt_in(self):
        source = SCRIPT.with_name("privileged.sh").read_text()
        functions = source[source.index("stop_child() {"):source.index("\ntrap cleanup EXIT")]
        body = functions + r"""
debug_timing="$TIMING"
guard_installed=true
workdir=/unused
SUDO_UID=1000
sudo_gid=1000
wan_iface=veth0
sing_pid=''
awg_pid=123
awg_iface=awgabcdef
rule_tag=vpn-route:fixture
root_proxy_dir=''
mock_setpriv() { :; }
mock_nft() { :; }
cleanup_by_tag() { :; }
stop_child() { :; }
cleanup_awg_interface() { :; }
VPN_ROUTE_SETPRIV=mock_setpriv
VPN_ROUTE_NFT=mock_nft
VPN_ROUTE_IP=false
cleanup
"""
        for enabled in ("false", "true"):
            with self.subTest(enabled=enabled):
                result = subprocess.run(["bash", "-c", "set -euo pipefail\n" + body],
                    env=dict(os.environ, TIMING=enabled), capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                for stage in ("forwarding", "backend", "interface"):
                    self.assertEqual(f"timing teardown/{stage} " in result.stderr, enabled == "true")
                    if enabled == "true":
                        self.assertRegex(result.stderr, rf"timing teardown/{stage} [0-9]+\.[0-9]{{2}}s")

    def test_guardian_stays_alive_until_owner_closes_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / 'wireguard.conf'
            conf.write_text('stub')
            stop = root / 'stop.fifo'
            os.mkfifo(stop, 0o600)
            helper = root / 'helper'
            helper.write_text('#!' + shutil.which('bash') + '\nset -eu\n'
                              '[[ "$#" == 6 && "$6" == --timing ]]\n'
                              'touch "$(dirname "$2")/helper-ready"\n'
                              'cat >/dev/null\n'
                              'touch "$(dirname "$2")/helper-ended"\n')
            helper.chmod(0o700)
            sudo = root / 'fake-sudo'
            sudo.write_text('#!' + shutil.which('bash') + '\nset -eu\n[[ "$1" == -n ]] && shift\nexec "$@"\n')
            sudo.chmod(0o700)
            session = root / 'session-test.sh'
            session.write_text(SCRIPT.read_text().replace('/run/wrappers/bin/sudo', str(sudo)))
            proc = subprocess.Popen(['bash', str(session), 'wireguard', str(conf),
                                     '192.0.2.1', '443', 'udp', '', str(stop), str(os.getpid()), 'hold', '--timing'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    env=dict(os.environ, VPN_ROUTE_PRIVILEGED_BIN=str(helper)))
            try:
                deadline = time.monotonic() + 7
                while not (root / 'session-ready').exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue((root / 'session-ready').exists())
                self.assertIsNone(proc.poll(), 'guardian must outlive tunnel readiness')
                fd = os.open(stop, os.O_WRONLY)
                os.write(fd, b'stop\n')
                os.close(fd)
                out, err = proc.communicate(timeout=7)
                self.assertEqual(proc.returncode, 0, (out, err))
                self.assertTrue((root / 'helper-ended').exists())
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    def test_standalone_tun_wait_delayed_exit_and_timeout(self):
        # Source only pure polling/scanning functions, never privileged setup.
        source = SCRIPT.with_name("privileged.sh").read_text()
        start = source.index("scan_proxy_start() {")
        end = source.index("\n}\n", source.index("wait_proxy_tun() {")) + 3
        function = source[start:end]
        for case, body, expected in (
                ("delay", """
calls=0
marker="$FIXTURE_ROOT/backend-started"
mock_ip() { [[ "$*" == "link show dev tun0" ]]; }
VPN_ROUTE_IP=mock_ip
# The TUN already exists. The native start event arrives on the third tick.
sleep() {
  calls=$((calls+1))
  if [[ "$calls" == 3 ]]; then
    printf '%s\\n' '+0000 2026-12-04 10:00:00 INFO sing-box started (0.03s)' |
      scan_proxy_start "$marker"
  fi
}
wait_proxy_tun "$$" "$marker"
[[ "$calls" == 3 ]]
""", 0),
                ("exit", """
mock_ip() { echo 'unexpected IP call' >&2; return 0; }
VPN_ROUTE_IP=mock_ip
(exit 1) & child=$!
wait "$child" || true
wait_proxy_tun "$child" "$FIXTURE_ROOT/backend-started"
""", 1),
                ("timeout", """
calls=0
mock_ip() { return 0; }
VPN_ROUTE_IP=mock_ip
sleep() { calls=$((calls+1)); }
if wait_proxy_tun "$$" "$FIXTURE_ROOT/backend-started"; then exit 2; fi
[[ "$calls" == 100 ]]
exit 1
""", 1)):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(["bash","-c","set -euo pipefail\n"+function+"\n"+body],
                                        env=dict(os.environ,FIXTURE_ROOT=tmp),
                                        capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,expected,result.stderr)
                if case=="exit":
                    self.assertIn("exited before TUN initialization",result.stderr)
                    self.assertNotIn("unexpected IP call",result.stderr)
                elif case=="timeout":
                    self.assertIn("TUN initialization timed out",result.stderr)

    def test_standalone_quic_udp_guard_forwarding_and_cleanup_contract(self):
        # Exercise the actual shell rule generation and cleanup ordering with
        # only ip/nft/host calls stubbed. Never run privileged network setup.
        source = SCRIPT.with_name("privileged.sh").read_text()
        start = source.index("# Namespace egress deny")
        end = source.index("if [[ \"$kind\" == amneziawg ]]; then\n  wan_gateway=",start)
        cleanup_start = source.index("stop_child() {")
        cleanup_end = source.index("\ntrap cleanup EXIT",cleanup_start)
        script = """
kind=proxy
network=udp
wan_iface=veth0
host_iface=veth-host
server_ip=192.0.2.1
server_port=443
rule_tag=vpn-route:fixture
guard_installed=false
sing_pid=''
awg_pid=''
root_proxy_dir=''
workdir="$FIXTURE_ROOT"
SUDO_UID=1000
sudo_gid=1000
VPN_ROUTE_SETPRIV=mock_setpriv
mock_setpriv() { :; }
mock_nft() {
  printf 'ns %s\\n' "$*"
  if [[ "$*" == '-f -' ]]; then cat; fi
}
host_nft() { printf 'host %s\\n' "$*"; }
gc_stale() { :; }
cleanup_by_tag() { printf 'cleanup %s\\n' "$1"; }
VPN_ROUTE_NFT=mock_nft
VPN_ROUTE_IP=false
""" + source[start:end] + source[cleanup_start:cleanup_end] + "\ncleanup\n"
        result = subprocess.run(["bash","-c","set -euo pipefail\n"+script],
                                capture_output=True,text=True,timeout=5,env=dict(os.environ,FIXTURE_ROOT="/unused"))
        self.assertEqual(result.returncode,0,result.stderr)
        output = result.stdout
        self.assertIn('policy drop',output)
        self.assertIn('ns add rule inet vpn_route_guard output oifname veth0 ip daddr 192.0.2.1 udp dport 443 accept',output)
        self.assertNotIn('tcp dport 443',output)
        self.assertIn('host insert rule inet filter forward iifname veth-host ip daddr 192.0.2.1 udp dport 443',output)
        self.assertIn('host insert rule inet filter forward oifname veth-host ip saddr 192.0.2.1 udp sport 443',output)
        self.assertLess(output.index('ns insert rule inet vpn_route_guard output counter drop'),
                        output.index('cleanup vpn-route:fixture'))
        self.assertNotIn('delete table inet vpn_route_guard',output)

    def test_guardian_detects_helper_failure_after_readiness(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root/"sing-box.json"
            conf.write_text("{}")
            stop = root/"stop.fifo"
            os.mkfifo(stop,0o600)
            helper = root/"helper"
            helper.write_text("#!"+shutil.which("bash")+"\nset -eu\n"
                              'root="$(dirname "$2")"\n'
                              'touch "$root/helper-ready"\n'
                              'while [[ ! -f "$root/fail" ]]; do sleep .02; done\n'
                              'echo "vpn-route composite: sing-box process exited unexpectedly" >&2\n'
                              'echo "native secret-sentinel" >&2\nexit 1\n')
            helper.chmod(0o700)
            sudo = root/"fake-sudo"
            sudo.write_text("#!"+shutil.which("bash")+'\nshift\nexec "$@"\n')
            sudo.chmod(0o700)
            session = root/"session-test.sh"
            session.write_text(SCRIPT.read_text().replace("/run/wrappers/bin/sudo",str(sudo)))
            proc = subprocess.Popen(["bash",str(session),"composite",str(conf),"none","1",
                "both","",str(stop),str(os.getpid()),"hold"],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env=dict(os.environ,VPN_ROUTE_PRIVILEGED_BIN=str(helper)))
            try:
                deadline = time.monotonic()+5
                while not (root/"session-ready").exists() and time.monotonic()<deadline:
                    time.sleep(.02)
                self.assertTrue((root/"session-ready").exists())
                self.assertIsNone(proc.poll())
                (root/"fail").touch()
                out, err = proc.communicate(timeout=5)
                self.assertNotEqual(proc.returncode,0)
                self.assertFalse((root/"session-ready").exists())
                self.assertIn(b"privileged helper exited unexpectedly",err)
                self.assertNotIn(b"secret-sentinel",out+err)
            finally:
                (root/"fail").touch()
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=3)

    def test_guardian_withdraws_ready_while_helper_still_cleaning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root/"sing-box.json"
            conf.touch()
            stop = root/"stop.fifo"
            os.mkfifo(stop,0o600)
            helper = root/"helper"
            helper.write_text("#!"+shutil.which("bash")+"\nset -eu\n"
                              'root="$(dirname "$2")"\n'
                              'touch "$root/helper-ready"\n'
                              'while [[ ! -f "$root/fail" ]]; do sleep .02; done\n'
                              'rm "$root/helper-ready"\n'
                              'touch "$root/drop-installed"\n'
                              'while [[ ! -f "$root/release" ]]; do sleep .02; done\n'
                              'touch "$root/helper-ended"\nexit 1\n')
            helper.chmod(0o700)
            sudo = root/"sudo"
            sudo.write_text("#!"+shutil.which("bash")+'\nshift\nexec "$@"\n')
            sudo.chmod(0o700)
            session = root/"session.sh"
            session.write_text(SCRIPT.read_text().replace("/run/wrappers/bin/sudo",str(sudo)))
            proc = subprocess.Popen(["bash",str(session),"proxy",str(conf),"192.0.2.1","443",
                "tcp","",str(stop),str(os.getpid()),"hold"],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env=dict(os.environ,VPN_ROUTE_PRIVILEGED_BIN=str(helper)))
            try:
                deadline = time.monotonic()+5
                while not (root/"session-ready").is_file() and time.monotonic()<deadline:
                    time.sleep(.02)
                self.assertTrue((root/"session-ready").is_file())
                (root/"fail").touch()
                deadline = time.monotonic()+4
                while (root/"session-ready").exists() and time.monotonic()<deadline:
                    time.sleep(.02)
                self.assertFalse((root/"session-ready").exists())
                self.assertTrue((root/"drop-installed").exists())
                self.assertFalse((root/"helper-ended").exists())
                self.assertIsNone(proc.poll(), "guardian must wait for privileged cleanup")
                (root/"release").touch()
                _, err = proc.communicate(timeout=5)
                self.assertNotEqual(proc.returncode,0)
                self.assertIn(b"helper readiness revoked",err)
            finally:
                (root/"fail").touch()
                (root/"release").touch()
                if proc.poll() is None:
                    proc.communicate(timeout=5)

    def test_standalone_cleanup_negative_paths(self):
        source = SCRIPT.with_name("privileged.sh").read_text()
        start = source.index("stop_child() {")
        end = source.index("\ntrap cleanup EXIT", start)
        for marker, drop, wan, host in ((0,0,0,0),(0,1,0,0),(0,1,1,0),(1,0,0,0),(0,1,1,1)):
            with self.subTest(marker=marker,drop=drop,wan=wan,host=host):
                body = """
guard_installed=true
workdir=/unused
SUDO_UID=1000
sudo_gid=1000
wan_iface=veth0
sing_pid=123
awg_pid=''
rule_tag=vpn-route:fixture
root_proxy_dir=''
mock_setpriv() { echo revoke; return "$MARKER"; }
mock_nft() { echo drop; return "$DROP"; }
mock_ip() { echo wan-down; return "$WAN"; }
cleanup_by_tag() { echo forwarding; return "$HOST"; }
VPN_ROUTE_SETPRIV=mock_setpriv
VPN_ROUTE_NFT=mock_nft
VPN_ROUTE_IP=mock_ip
""" + source[start:end] + """
stop_child() { echo child; }
cleanup
"""
                result = subprocess.run(["bash","-c","set -euo pipefail\n"+body],
                    capture_output=True,text=True,timeout=5,
                    env=dict(os.environ,MARKER=str(marker),DROP=str(drop),WAN=str(wan),HOST=str(host)))
                expected = ["revoke","drop"] + (["wan-down"] if drop else []) + ["forwarding","child"]
                self.assertEqual(result.stdout.splitlines(),expected)
                self.assertEqual(result.returncode,int(bool(marker or drop and wan or host)))
                if drop and wan:
                    self.assertIn("namespace egress closure unconfirmed",result.stderr)
                if marker:
                    self.assertIn("unable to revoke helper readiness",result.stderr)
                if host:
                    self.assertIn("scoped forwarding cleanup failed",result.stderr)

    def test_optional_probe_cannot_bypass_local_readiness(self):
        for exits_early in (False, True):
            with self.subTest(exits_early=exits_early), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                conf = root/"sing-box.json"
                conf.write_text("{}")
                stop = root/"stop.fifo"
                os.mkfifo(stop,0o600)
                helper = root/"helper"
                helper.write_text("#!"+shutil.which("bash")+"\nset -eu\n"
                                  'root="$(dirname "$2")"\n'
                                  'touch "$root/helper-started"\n'
                                  'while [[ ! -f "$root/release" ]]; do sleep .02; done\n'
                                  + ('echo "vpn-route: sing-box exited before TUN initialization" >&2\nexit 1\n'
                                     if exits_early else 'touch "$root/helper-ready"\ncat >/dev/null\n'))
                helper.chmod(0o700)
                sudo = root/"fake-sudo"
                sudo.write_text("#!"+shutil.which("bash")+'\nshift\nexec "$@"\n')
                sudo.chmod(0o700)
                curl = root/"curl"
                curl.write_text("#!"+shutil.which("bash")+'\ntouch "$FIXTURE_ROOT/probe-called"\n')
                curl.chmod(0o700)
                session = root/"session-test.sh"
                session.write_text(SCRIPT.read_text().replace("/run/wrappers/bin/sudo",str(sudo)))
                proc = subprocess.Popen(["bash",str(session),"proxy",str(conf),"192.0.2.1","443",
                    "tcp","https://example.invalid",str(stop),str(os.getpid()),"hold"],
                    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    env=dict(os.environ,VPN_ROUTE_PRIVILEGED_BIN=str(helper),
                             FIXTURE_ROOT=str(root),PATH=str(root)+":"+os.environ["PATH"]))
                try:
                    deadline = time.monotonic()+3
                    while not (root/"helper-started").exists() and time.monotonic()<deadline:
                        time.sleep(.02)
                    self.assertTrue((root/"helper-started").exists())
                    # No marker or connectivity probe is allowed before local readiness.
                    self.assertFalse((root/"probe-called").exists())
                    self.assertFalse((root/"session-ready").exists())
                    (root/"release").touch()
                    if exits_early:
                        proc.communicate(timeout=5)
                        self.assertNotEqual(proc.returncode,0)
                        self.assertFalse((root/"probe-called").exists())
                        self.assertFalse((root/"session-ready").exists())
                    else:
                        deadline = time.monotonic()+4
                        while not (root/"session-ready").exists() and time.monotonic()<deadline:
                            time.sleep(.02)
                        self.assertTrue((root/"probe-called").exists())
                        self.assertTrue((root/"session-ready").exists())
                        fd = os.open(stop,os.O_WRONLY|os.O_NONBLOCK)
                        os.write(fd,b"stop\n")
                        os.close(fd)
                        proc.communicate(timeout=5)
                        self.assertEqual(proc.returncode,0)
                finally:
                    (root/"release").touch()
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.communicate(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.communicate(timeout=3)


if __name__ == '__main__':
    unittest.main()
