"""C04 end-to-end rootless CLI and actual PTY fixtures."""
import contextlib
import errno
import fcntl
import io
import json
import subprocess
import threading
import os
from pathlib import Path
import pty
import select
import signal
import struct
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import cli
from check_state import CheckStore, CheckStateError


class DashboardTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.profiles=self.root/"profiles"
        folder=self.profiles/"wireguard"/"g"
        folder.mkdir(parents=True)
        for name in ("a","b","c"):
            (folder/(name+".conf")).write_text("[Peer]\nEndpoint = example.invalid:51820\n")
        self.runtime=self.root/"runtime"
        self.runtime.mkdir(mode=0o700)
        env=patch.dict(os.environ,{"VPN_ROUTE_PROFILE_DIR":str(self.profiles),
                 "XDG_STATE_HOME":str(self.root/"state"),"XDG_RUNTIME_DIR":str(self.runtime),
                 "VPN_ROUTE_PRIVILEGED_BIN":"/fixture/privileged","TERM":"xterm-256color",
                 "VPN_ROUTE_DEBUG_TIMING":"0","C04_FIXTURE_ROOT":str(self.root)})
        env.start()
        self.addCleanup(env.stop)
        self.store=CheckStore(self.profiles)

    def invoke(self,*args):
        with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            status=cli.main(list(args))
        return status,out.getvalue(),err.getvalue()

    def fake_run(self, argv, *, entries, diagnostic):
        name=argv[1]
        kind,source=entries[name]
        diagnostic["digest"]=cli.profile_digest(cli.capture_profile(kind,source,entries))
        return 0 if name!="g/b" else 22

    def test_explicit_selection_coordinator_reset_order_and_results(self):
        with patch.object(cli, "run", side_effect=self.fake_run):
            self.assertEqual(self.invoke("check", "g/c")[0], 0)
        seen = []
        def launch(argv, *, entries, diagnostic):
            name = argv[1]
            seen.append(name)
            if len(seen) == 1:
                self.assertEqual(set(self.store.read("vpn")), {"g/c"})
            if name == "g/b":
                raise ValueError("fixture expected profile error")
            return self.fake_run(argv, entries=entries, diagnostic=diagnostic)
        with patch.object(cli, "profiles", wraps=cli.profiles) as discovery, \
             patch.object(cli, "run", side_effect=launch):
            status, _, output = self.invoke("check", "--output", "plain", "--target", "g/b",
                                             "--target", "g/a", "--target", "g/b")
        discovery.assert_called_once_with()
        self.assertEqual(seen, ["g/b", "g/a"])
        self.assertEqual(status, 1)
        rows = self.store.read("vpn")
        self.assertEqual({key: row["outcome"] for key, row in rows.items()},
                         {"g/a": "PASS", "g/b": "FAIL", "g/c": "PASS"})
        self.assertIn("g/a", output)
        self.assertIn("g/b", output)
        self.assertNotIn("vpn-route list", output)

    def test_explicit_selection_cancel_and_no_save(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            seen = []
            def launch(argv, *, entries, diagnostic):
                seen.append(argv[1])
                if len(seen) == 2:
                    signal.raise_signal(sig)
                    self.fail("signal did not interrupt")
                return self.fake_run(argv, entries=entries, diagnostic=diagnostic)
            with patch.object(cli, "run", side_effect=launch):
                status, _, output = self.invoke("check", "--target", "g/a", "--target", "g/b",
                                                 "--target", "g/c")
            self.assertEqual(status, 128 + sig)
            self.assertEqual(seen, ["g/a", "g/b"])
            self.assertEqual(set(self.store.read("vpn")), {"g/a"})
            self.assertIn("interrupted", output.lower())
        with patch.object(CheckStore, "__init__", side_effect=AssertionError("state accessed")), \
             patch.object(cli, "run", side_effect=self.fake_run):
            self.assertEqual(self.invoke("check", "-N", "--target", "g/a", "--target", "g/c")[0], 0)

    def test_explicit_selection_overlap_and_supersession(self):
        seen = []
        def launch(argv, *, entries, diagnostic):
            seen.append(argv[1])
            if argv[1] == "g/b":
                self.store.reset(["g/b"], "vpn")
            return self.fake_run(argv, entries=entries, diagnostic=diagnostic)
        with patch.object(cli, "run", side_effect=launch):
            status, _, output = self.invoke("check", "--target", "g", "--target", "g/b", "--target", "g")
        self.assertEqual(seen, ["g/a", "g/b", "g/c"])
        self.assertEqual(status, 1)
        self.assertEqual(set(self.store.read("vpn")), {"g/a", "g/c"})
        self.assertIn("superseded", output)

    def test_exact_snapshot_and_offline_filters(self):
        path=self.profiles/"wireguard"/"g"/"a.conf"
        original=cli.profile_digest(cli.capture_bytes(path))

        @contextlib.contextmanager
        def tunnel(name,kind,snapshot,owner,**kwargs):
            self.assertEqual(cli.profile_digest(snapshot),original)
            path.write_text("[Peer]\nEndpoint = changed.invalid:51820\n")
            yield {"namespace":"fixture"}

        with patch.object(cli,"tunnel_session",side_effect=tunnel), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"session_alive",return_value=True), \
             patch.object(cli,"run_user_application",return_value=0):
            self.assertEqual(self.invoke("check","g/a")[0],0)
        self.assertEqual(self.store.read("vpn")["g/a"]["digest"],original)
        with patch.object(cli,"resolve_ipv4",side_effect=AssertionError("DNS")), \
             patch.object(cli,"run",side_effect=AssertionError("network")):
            self.assertEqual(self.invoke("list","--output","tsv","--stale")[1],"g/a\twireguard\n")
            self.assertEqual(self.invoke("list","--output","tsv","--unchecked")[1],"g/b\twireguard\ng/c\twireguard\n")
            self.assertEqual(self.invoke("list","--output","tsv","--ping-server","--unchecked")[1],
                             "g/a\twireguard\ng/b\twireguard\ng/c\twireguard\n")
            self.assertIn("STALE",self.invoke("list","--output","table")[1])

    def test_no_save_and_unfiltered_tsv_bypass_corrupt_state(self):
        with patch.object(cli,"run",side_effect=self.fake_run):
            self.assertEqual(self.invoke("check","g/a")[0],0)
        db=self.root/"state"/"vpn-route"/"checks"/self.store.scope/"results.sqlite3"
        db.write_bytes(b"corrupt")
        with patch.object(cli,"run",side_effect=self.fake_run) as probe:
            self.assertEqual(self.invoke("check","g/a")[0],1)
            probe.assert_not_called()
            result=self.invoke("check","--no-save","g/a")
            self.assertEqual(result[0],0)
            self.assertIn("Results not saved",result[2])
            self.assertEqual(db.read_bytes(),b"corrupt")
        self.assertEqual(self.invoke("list","--output","tsv","--group","g")[0],0)
        self.assertEqual(self.invoke("list","--output","tsv","--passed")[0],1)
        self.assertEqual(self.invoke("list","--summary")[0],1)
        self.assertIn("unavailable",self.invoke("list","--output","table")[1].lower())

    def test_check_incremental_commit_and_cancel(self):
        seen=[]
        def run(argv,*,entries,diagnostic):
            name=argv[1]
            seen.append(name)
            if name=="g/a":
                self.assertEqual(self.store.read("vpn"),{})
                return self.fake_run(argv,entries=entries,diagnostic=diagnostic)
            self.assertEqual(set(self.store.read("vpn")),{"g/a"})
            signal.raise_signal(signal.SIGINT)
            self.fail("check continued")
        with patch.object(cli,"run",side_effect=run):
            status,_,output=self.invoke("check","g")
        self.assertEqual(status,130)
        self.assertEqual(seen,["g/a","g/b"])
        self.assertEqual(set(self.store.read("vpn")),{"g/a"})
        self.assertIn("Check interrupted",output)
        self.assertNotIn("FAIL g/b",output)

    def test_save_failure_and_supersession_are_not_network_failures(self):
        with patch.object(cli,"run",side_effect=self.fake_run), \
             patch.object(CheckStore,"save",side_effect=CheckStateError("private")):
            result=self.invoke("check","g/a")
            self.assertEqual(result[0],1)
            self.assertIn("PASS",result[2])
            self.assertIn("save errors",result[2])
            self.assertNotIn("private",result[2])
            self.assertEqual(self.invoke("check","g/b")[0],22)
        with patch.object(cli,"run",side_effect=self.fake_run),patch.object(CheckStore,"save",return_value=False):
            result=self.invoke("check","g/a")
            self.assertEqual(result[0],0)
            self.assertIn("superseded",result[2])

    def test_list_selection_and_completion(self):
        (self.profiles/"wireguard"/"g.conf").write_text("fixture")
        self.assertEqual(self.invoke("list","g")[1],"g\twireguard\n")
        self.assertEqual(self.invoke("list","g","--group")[1],"g/a\twireguard\ng/b\twireguard\ng/c\twireguard\n")
        with self.assertRaises(ValueError):
            self.invoke("list","--group")
        with self.assertRaises(ValueError):
            self.invoke("list","--output","tsv","--verbose")
        self.assertEqual([x[1] for x in cli.completion_suggestions(["list","--output"])],
                         ["auto","table","plain","tsv"])

    def _pty_cancel(self, sig):
        fixture=Path(__file__).with_name("check_pty_fixture.py")
        pid,master=pty.fork()
        if pid==0:
            os.execv(sys.executable,[sys.executable,str(fixture)])
        output=bytearray()
        status=None
        def drain(wait):
            if select.select([master],[],[],wait)[0]:
                try:
                    output.extend(os.read(master,65536))
                except OSError as exc:
                    if exc.errno!=errno.EIO:
                        raise
        try:
            fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack("HHHH",30,120,0,0))
            deadline=time.monotonic()+12
            while not (self.root/"active").exists() and time.monotonic()<deadline:
                drain(.1)
            self.assertTrue((self.root/"active").exists(),output[-3000:].decode(errors="replace"))
            for _ in range(5):
                drain(.1)
            fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack("HHHH",12,40,0,0))
            for _ in range(5):
                drain(.1)
            if sig==signal.SIGINT:
                os.write(master,b"\x03")
            else:
                os.kill(pid,sig)
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                drain(.1)
                done,value=os.waitpid(pid,os.WNOHANG)
                if done:
                    status=value
                    break
            self.assertIsNotNone(status,output[-3000:].decode(errors="replace"))
            self.assertEqual(os.waitstatus_to_exitcode(status),128+sig,output[-3000:].decode(errors="replace"))
            self.assertIn(b"\x1b[?25l",output)
            self.assertIn(b"\x1b[?25h",output)
            self.assertIn(b"Check interrupted",output)
            self.assertNotIn(b"SYNTHETIC-PRIVATE",output)
            self.assertEqual(set(self.store.read("vpn")),{"g/a"})
            self.assertEqual((self.root/"cleanup").read_text().splitlines(),["g/a","g/b"])
        finally:
            os.close(master)
            if status is None:
                try:
                    os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid,0)

    def test_actual_pty_foreground_ctrl_c_and_resize(self):
        self._pty_cancel(signal.SIGINT)

    def test_actual_pty_foreground_sigterm(self):
        self._pty_cancel(signal.SIGTERM)

    def test_explicit_targets_actual_pty_dashboard_cancel(self):
        with patch.dict(os.environ, {"C05_EXPLICIT_TARGETS": "1"}):
            self._pty_cancel(signal.SIGINT)


    def test_plain_list_and_stale_context(self):
        with patch.object(cli,"run",side_effect=self.fake_run):
            self.assertEqual(self.invoke("check","g")[0],1)
        path=self.profiles/"wireguard"/"g"/"a.conf"
        path.write_text("[Peer]\nEndpoint = changed.invalid:51820\n")
        plain=self.invoke("list","--output","plain","--verbose")[1]
        table=self.invoke("list","--output","table","--verbose")[1]
        self.assertNotEqual(plain,table)
        self.assertIn("Configuration changed",plain)
        self.assertIn("Previous: PASS",plain)
        self.assertNotIn("Last check: VPN connectivity",plain)
        self.assertIn("3 profiles",plain)
        self.assertNotIn("\x1b[",plain)
        self.assertIn("Summary · ICMP",self.invoke("list","--summary","--ping-server")[1])

    def test_icmp_composite_snapshot_survives_dependency_change(self):
        routes=self.profiles/"routes"
        routes.mkdir()
        (routes/"combo.json").write_text(json.dumps({"version":1,"connections":{"work":"g/a","personal":"g/b"}}))
        a=self.profiles/"wireguard"/"g"/"a.conf"
        b=self.profiles/"wireguard"/"g"/"b.conf"
        a.write_text("[Peer]\nEndpoint = first.invalid:51820\n")
        b.write_text("[Peer]\nEndpoint = second.invalid:51821\n")
        entries=cli.profiles()
        kind,source=entries["combo"]
        expected=cli.profile_digest(cli.capture_profile(kind,source,entries))
        seen=[]
        def resolve(host):
            seen.append(host)
            if host=="first.invalid":
                b.write_text("[Peer]\nEndpoint = mutated.invalid:51821\n")
            return "192.0.2.1"
        from check_control import CheckCancellation
        with patch.object(cli,"resolve_ipv4",side_effect=resolve), \
             patch.object(CheckCancellation,"foreground",return_value=0) as ping:
            self.assertEqual(self.invoke("check","--ping-server","combo")[0],0)
        self.assertEqual(seen,["first.invalid","second.invalid"])
        self.assertEqual(ping.call_count,2)
        row=self.store.read("icmp")["combo"]
        self.assertEqual((row["kind"],row["digest"]),("composite",expected))
        self.assertEqual(self.invoke("list","--ping-server","--stale","--output","tsv")[1],"combo\tcomposite\n")

    def test_manual_group_captures_later_member_at_check_time(self):
        b=self.profiles/"wireguard"/"g"/"b.conf"
        observed={}
        @contextlib.contextmanager
        def tunnel(name,kind,snapshot,owner,**kwargs):
            observed[name]=cli.profile_digest(snapshot)
            if name=="g/a":
                b.write_text("[Peer]\nEndpoint = changed.invalid:51820\n")
            yield {"namespace":"fixture"}
        with patch.object(cli,"tunnel_session",side_effect=tunnel), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"session_alive",return_value=True), \
             patch.object(cli,"run_user_application",return_value=0):
            self.assertEqual(self.invoke("check","g")[0],0)
        self.assertEqual(observed["g/b"],cli.profile_digest(cli.capture_bytes(b)))
        self.assertEqual({name:r["digest"] for name,r in self.store.read("vpn").items()},observed)

    def test_actual_icmp_child_cancel(self):
        # Substitute only ping executable; production CheckCancellation owns
        # the actual child and the CLI executes the real endpoint/snapshot path.
        real_popen=subprocess.Popen
        for sig in (signal.SIGINT,signal.SIGTERM):
            with self.subTest(sig=sig):
                active=self.root/"ping-active"
                active.unlink(missing_ok=True)
                children=[]
                def spawn(argv,**kwargs):
                    self.assertEqual(argv[0],"ping")
                    code="import pathlib,time; pathlib.Path("+repr(str(active))+").touch(); time.sleep(30)"
                    proc=real_popen([sys.executable,"-c",code],**kwargs)
                    children.append(proc)
                    return proc
                stop=threading.Event()
                def interrupt():
                    until=time.monotonic()+5
                    while not stop.is_set() and time.monotonic()<until:
                        if active.exists():
                            os.kill(os.getpid(),sig)
                            return
                        stop.wait(.01)
                sender=threading.Thread(target=interrupt,daemon=True)
                sender.start()
                try:
                    with patch.object(cli,"resolve_ipv4",return_value="192.0.2.1"), \
                         patch.object(cli.subprocess,"Popen",side_effect=spawn):
                        result=self.invoke("check","--ping-server","g")
                    self.assertEqual(result[0],128+sig)
                    self.assertIn("Check interrupted",result[2])
                    self.assertEqual(len(children),1)
                    self.assertIsNotNone(children[0].poll())
                    self.assertEqual(self.store.read("icmp"),{})
                finally:
                    stop.set()
                    sender.join(3)
                    for proc in children:
                        if proc.poll() is None:
                            proc.kill()
                        proc.wait()


    def test_result_commit_boundary_records_signal_and_preserves_commit(self):
        original=CheckStore.save
        for sig in (signal.SIGINT,signal.SIGTERM):
            seen=[]
            def run(argv,*,entries,diagnostic):
                seen.append(argv[1])
                return self.fake_run(argv,entries=entries,diagnostic=diagnostic)
            def save(store,*args,**kwargs):
                signal.raise_signal(sig)
                return original(store,*args,**kwargs)
            with patch.object(cli,"run",side_effect=run),patch.object(CheckStore,"save",save):
                status,_,output=self.invoke("check","g")
            self.assertEqual(status,128+sig)
            self.assertEqual(seen,["g/a"])
            self.assertEqual(set(self.store.read("vpn")),{"g/a"})
            self.assertIn("Check interrupted",output)

    def test_no_save_and_unfiltered_tsv_do_not_import_sqlite_in_fresh_process(self):
        invalid=self.root/"not-a-directory"
        invalid.write_text("unchanged")
        source=Path(cli.__file__).parent
        program = """
import builtins,sys
sys.path.insert(0,sys.argv[1])
original=builtins.__import__
def guard(name,*args,**kwargs):
    if name in ('sqlite3','check_state') or name.startswith('sqlite3.'):
        raise AssertionError('check result storage imported')
    return original(name,*args,**kwargs)
builtins.__import__=guard
import cli
cli.run=lambda *args,**kwargs:0
assert cli.main(['check','--no-save','g/a'])==0
assert cli.main(['list','--output','tsv'])==0
"""
        env=dict(os.environ,XDG_STATE_HOME=str(invalid))
        result=subprocess.run([sys.executable,"-c",program,str(source)],env=env,
                              capture_output=True,text=True,timeout=10)
        # Discovery can warn about unavailable subscription state; manual
        # profiles must still work without touching the result DB.
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(invalid.read_text(),"unchanged")


    def test_vpn_snapshot_binding_for_all_manual_backends(self):
        for kind,suffix,original,changed in (
            ("wireguard",".conf","[Peer]\nEndpoint = example.invalid:51820\n","[Peer]\nEndpoint = other.invalid:51820\n"),
            ("amneziawg",".conf","[Peer]\nEndpoint = example.invalid:51820\n","[Peer]\nEndpoint = other.invalid:51820\n"),
            ("proxy",".json",json.dumps({"type":"trojan","server":"example.invalid","server_port":443,"password":"synthetic"}),json.dumps({"type":"trojan","server":"other.invalid","server_port":443,"password":"synthetic"})),
            ("composite",".json",json.dumps({"version":1,"connections":{"work":"g/a","personal":"g/b"}}),None)):
            with self.subTest(kind=kind):
                folder=self.profiles/({"composite":"routes"}.get(kind,kind))
                folder.mkdir(exist_ok=True)
                name="snapshot-"+kind
                path=folder/(name+suffix)
                path.write_text(original)
                entries=cli.profiles()
                expected=cli.profile_digest(cli.capture_profile(kind,entries[name][1],entries))
                @contextlib.contextmanager
                def tunnel(logical,actual_kind,snapshot,owner,**kwargs):
                    self.assertEqual((logical,actual_kind),(name,kind))
                    self.assertEqual(cli.profile_digest(snapshot),expected)
                    if changed is None:
                        (self.profiles/"wireguard"/"g"/"b.conf").write_text("[Peer]\nEndpoint = changed.invalid:51820\n")
                    else:
                        path.write_text(changed)
                    yield {"namespace":"fixture"}
                with patch.object(cli,"tunnel_session",side_effect=tunnel), \
                     patch.object(cli,"app_command",side_effect=lambda app,*args,**kwargs:app), \
                     patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
                     patch.object(cli,"session_alive",return_value=True), \
                     patch.object(cli,"run_user_application",return_value=0):
                    self.assertEqual(self.invoke("check",name)[0],0)
                row=self.store.read("vpn")[name]
                self.assertEqual((row["kind"],row["digest"],row["outcome"]),(kind,expected,"PASS"))
                self.assertEqual(self.invoke("list",name,"--stale","--output","tsv")[1],f"{name}\t{kind}\n")
