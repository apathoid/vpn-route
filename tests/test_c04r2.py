"""C04R.2 targeted reproductions of CLI, rendering and ownership edge cases."""
import contextlib
import errno
import fcntl
import pty
import select
import struct
import subprocess
import termios
import time
import io
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from dataclasses import replace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import cli
from check_state import CheckStore
from check_control import CheckCancellation, CheckInterrupted
from check_display import CheckDisplay, Snapshot
from list_display import render
from rich.console import Console


class EdgeTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.profiles=self.root/"profiles"
        self.folder=self.profiles/"wireguard"/"g"
        self.folder.mkdir(parents=True)
        for name in ("a","b"):
            (self.folder/(name+".conf")).write_text("[Peer]\nEndpoint=example.invalid:51820\n")
        runtime=self.root/"runtime"
        runtime.mkdir(mode=0o700)
        env=patch.dict(os.environ,{"VPN_ROUTE_PROFILE_DIR":str(self.profiles),
                   "XDG_STATE_HOME":str(self.root/"state"),"XDG_RUNTIME_DIR":str(runtime),
                   "VPN_ROUTE_DEBUG_TIMING":"0","TERM":"xterm-256color"})
        env.start()
        self.addCleanup(env.stop)
        self.store=CheckStore(self.profiles)

    def invoke(self,*args):
        with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            status=cli.main(list(args))
        return status,out.getvalue(),err.getvalue()

    def probe(self, argv, *, entries, diagnostic):
        name=argv[1]
        kind,source=entries[name]
        diagnostic["digest"]=cli.profile_digest(cli.capture_profile(kind,source,entries))
        return 0

    def test_explicit_url_parse_result_and_invalid_options_are_effect_free(self):
        url="https://example.invalid/path"
        with patch.object(cli,"run",side_effect=self.probe) as run:
            for args,expected,custom in [
                ([],cli.DEFAULT_CHECK_URL,False),
                (["--url",url],url,True),(["--url="+url],url,True),
                (["--ur",url],url,True),(["--ur="+url],url,True),
                (["--url",cli.DEFAULT_CHECK_URL],cli.DEFAULT_CHECK_URL,True)]:
                with self.subTest(args=args):
                    self.assertEqual(self.invoke("check",*args,"g/a")[0],0)
                    self.assertEqual(run.call_args.args[0][-1],expected)
                    self.assertEqual(bool(self.store.read("vpn")["g/a"]["custom_url"]),custom)
            previous=self.store.read("vpn")
            run.reset_mock()
            with patch.object(cli,"resolve_ipv4") as resolve,patch.object(CheckCancellation,"foreground") as ping:
                for args in (["--url="],["--ping-server","--url",url],
                             ["--ping-server","--ur",url],["--ping-server","--ur="+url],
                             ["--ping-server","--url="]):
                    with self.subTest(args=args), self.assertRaises(ValueError):
                        self.invoke("check",*args,"g/a")
                resolve.assert_not_called()
                ping.assert_not_called()
            run.assert_not_called()
            self.assertEqual(self.store.read("vpn"),previous)
            self.assertEqual(self.store.read("icmp"),{})
        with patch.object(cli,"resolve_ipv4",return_value="192.0.2.1"),patch.object(CheckCancellation,"foreground",return_value=0):
            self.assertEqual(self.invoke("check","--ping-server","g/a")[0],0)
        self.assertIsNone(self.store.read("icmp")["g/a"]["custom_url"])

    def test_invalid_utf8_discovery_retains_name_and_independent_profiles(self):
        (self.folder/"b.conf").write_bytes(b"\xff")
        entries=cli.profiles()
        self.assertEqual(set(entries),{"g/a","g/b"})
        self.assertIsNone(entries["g/b"][0])
        self.assertEqual(self.invoke("list")[1],"g/a\twireguard\ng/b\tunavailable\n")
        output=self.invoke("list","--output","plain","--verbose")[1]
        self.assertRegex(output,r"b\s+Unavailable")
        self.assertIn("Profile configuration unavailable",output)
        self.assertTrue(any(x[1]=="a" for x in cli.completion_suggestions(["run","g"])))

    def test_deep_composite_group_failure_is_local(self):
        routes=self.profiles/"routes"/"g"
        routes.mkdir(parents=True)
        (routes/"bad.json").write_text("["*2000+"0"+"]"*2000)
        seen=[]
        @contextlib.contextmanager
        def tunnel(name,kind,snapshot,owner,**kwargs):
            seen.append(name)
            yield {"namespace":"fixture"}
        with patch.object(cli,"tunnel_session",side_effect=tunnel), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"run_user_application",return_value=0):
            self.assertEqual(self.invoke("check","g")[0],1)
        self.assertEqual(seen,["g/a","g/b"])
        row=self.store.read("vpn")["g/bad"]
        self.assertEqual(row["outcome"],"FAIL")
        self.assertIsNone(row["digest"])

    def test_registry_cancel_immediately_after_publication(self):
        directory=cli.isolated_registry_dir()
        namespace="vo_vrabcdef-u"+str(os.getuid())
        metadata={"namespace":namespace}
        destination=directory/(namespace+".json")
        real_link=os.link
        def interrupt(source,target,*args,**kwargs):
            real_link(source,target,*args,**kwargs)
            if Path(target)==destination:
                signal.raise_signal(signal.SIGINT)
        with CheckCancellation(),patch.object(cli.os,"link",side_effect=interrupt):
            with self.assertRaises(CheckInterrupted):
                with cli.isolated_registration(metadata):
                    self.fail("registration did not observe cancellation")
        self.assertFalse(destination.exists())
        self.assertEqual(list(directory.iterdir()),[])


    def test_discovery_oversized_permission_and_disappearance(self):
        bad=self.folder/"b.conf"
        bad.write_bytes(b"x"*(1024*1024+1))
        self.assertIsNone(cli.profiles()["g/b"][0])
        bad.write_text("[Peer]\nEndpoint=example.invalid:51820\n")
        real_open=os.open
        for error in (PermissionError,FileNotFoundError,OSError):
            def inaccessible(path,*args,**kwargs):
                if path==bad:
                    raise error("private path sentinel")
                return real_open(path,*args,**kwargs)
            with self.subTest(error=error),patch.object(cli.os,"open",side_effect=inaccessible):
                catalog=cli.profiles()
                self.assertEqual(catalog["g/a"][0],"wireguard")
                self.assertIsNone(catalog["g/b"][0])
                self.assertNotIn("private path sentinel",self.invoke("list","--verbose")[1])
        real_lstat=Path.lstat
        def vanished(path,*args,**kwargs):
            if path==bad:
                raise FileNotFoundError("vanished")
            return real_lstat(path,*args,**kwargs)
        with patch.object(Path,"lstat",vanished):
            self.assertIsNone(cli.profiles()["g/b"][0])

    def test_broken_profile_stale_group_fail_and_ordinary_run(self):
        with patch.object(cli,"run",side_effect=self.probe):
            self.assertEqual(self.invoke("check","g/b")[0],0)
        (self.folder/"b.conf").write_bytes(b"\xff")
        self.assertEqual(self.invoke("list","--stale")[1],"g/b\tunavailable\n")
        self.assertEqual(self.invoke("list","--passed")[1],"")
        self.assertEqual(self.invoke("list","--unchecked")[1],"g/a\twireguard\n")
        output=self.invoke("list","--verbose")[1]
        self.assertIn("Previous: PASS",output)
        self.assertIn("Current configuration unavailable",output)
        launched=[]
        @contextlib.contextmanager
        def tunnel(name,kind,snapshot,owner,**kwargs):
            launched.append((name,kind))
            yield {"namespace":"fixture"}
        with patch.object(cli,"tunnel_session",side_effect=tunnel), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"run_user_application",return_value=0):
            self.assertEqual(self.invoke("run","--isolated","g/a","--","true")[0],0)
            with self.assertRaisesRegex(ValueError,"configuration unavailable"):
                self.invoke("run","--isolated","g/b","--","true")
            self.assertEqual(self.invoke("check","g/b")[0],1)
            self.assertEqual(self.invoke("check","g")[0],1)
        self.assertEqual(launched,[("g/a","wireguard"),("g/a","wireguard")])
        rows=self.store.read("vpn")
        self.assertEqual(rows["g/a"]["outcome"],"PASS")
        self.assertEqual(rows["g/b"]["outcome"],"FAIL")
        self.assertIsNone(rows["g/b"]["kind"])
        self.assertIsNone(rows["g/b"]["digest"])
        self.assertIn("g/b\tunavailable",self.invoke("list","--stale")[1])

    def test_unavailable_manual_name_still_collides_with_managed(self):
        sub=cli.subscription_module()
        store=sub.SubscriptionStore(self.profiles)
        with patch.object(sub,"fetch",return_value=b"trojan://synthetic-password@host.example.invalid:443?security=tls#b\n"), \
             patch.object(sub,"validate_profiles"):
            sub.synchronize(store,"g",lambda:set(),cli.proxy_contract_module(),
                            add=True,url="https://example.invalid/feed")
        names=store.load("g")["profiles"]
        slug=next(iter(names))
        (self.folder/(slug+".conf")).write_bytes(b"\xff")
        with self.assertRaisesRegex(ValueError,"manual and managed"):
            cli.profiles()

    def test_composite_dependency_unavailable_and_awg_detection(self):
        (self.folder/"b.conf").write_bytes(b"\xff")
        routes=self.profiles/"routes"
        routes.mkdir()
        (routes/"combo.json").write_text(json.dumps({"version":1,"connections":{"work":"g/a","personal":"g/b"}}))
        (self.folder/"awg.conf").write_text("[Interface]\nJc=1\n[Peer]\nEndpoint=example.invalid:51820\n")
        self.assertEqual(cli.profiles()["g/awg"][0],"amneziawg")
        with patch.object(cli,"tunnel_session") as tunnel,patch.object(cli,"resolve_ipv4") as resolve:
            for args in (["check","combo"],["check","--ping-server","combo"]):
                self.assertEqual(self.invoke(*args)[0],1)
            with self.assertRaisesRegex(ValueError,"dependency configuration unavailable"):
                self.invoke("run","--isolated","combo","--","true")
            tunnel.assert_not_called()
            resolve.assert_not_called()
        for kind in ("vpn","icmp"):
            self.assertIsNone(self.store.read(kind)["combo"]["digest"])

    def test_capture_kind_change_does_not_use_stale_backend(self):
        catalog=cli.profiles()
        (self.folder/"a.conf").write_text("[Interface]\nJc=1\n[Peer]\nEndpoint=example.invalid:51820\n")
        with patch.object(cli,"tunnel_session") as tunnel, \
             self.assertRaisesRegex(ValueError,"kind changed during capture"):
            cli.run(["--isolated","g/a","--","true"],entries=catalog)
        tunnel.assert_not_called()

    def test_expected_parser_errors_and_internal_exception_boundary(self):
        routes=self.profiles/"routes"/"g"
        routes.mkdir(parents=True)
        for name,value in (("bad1","{"),("bad2","{}"),
                           ("bad3",'{"connections":{"work":"missing","personal":"g/a"}}')):
            (routes/(name+".json")).write_text(value)
        # Deterministic parser RecursionError independent of CPython depth limits.
        (routes/"bad4.json").write_text('{"deep-fixture":true}')
        original=json.loads
        def parse(value,*args,**kwargs):
            if value=='{"deep-fixture":true}':
                raise RecursionError("private parser detail")
            return original(value,*args,**kwargs)
        with patch.object(cli.json,"loads",side_effect=parse), \
             patch.object(cli,"run_user_application",return_value=0), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"tunnel_session",side_effect=lambda *a,**k:contextlib.nullcontext({"namespace":"fixture"})):
            result=self.invoke("check","g")
        self.assertEqual(result[0],1)
        self.assertNotIn("private parser detail",result[2])
        rows=self.store.read("vpn")
        self.assertEqual(rows["g/a"]["outcome"],"PASS")
        for name in ("bad1","bad2","bad3","bad4"):
            row=rows["g/"+name]
            self.assertEqual(row["outcome"],"FAIL")
            self.assertIsNone(row["digest"])
        with patch.object(cli,"capture_profile",side_effect=RuntimeError("internal invariant")):
            with self.assertRaisesRegex(RuntimeError,"internal invariant"):
                self.invoke("check","g/a")

    def test_registry_before_publish_failed_publish_and_foreign_inode(self):
        directory=cli.isolated_registry_dir()
        namespace="vo_vrabcdef-u"+str(os.getuid())
        metadata={"namespace":namespace}
        destination=directory/(namespace+".json")
        # Pre-publication signal: no file/temporary registration survives.
        with CheckCancellation(),patch.object(cli.os,"link",side_effect=lambda *a,**k:signal.raise_signal(signal.SIGTERM)):
            with self.assertRaises(CheckInterrupted),cli.isolated_registration(metadata):
                self.fail("entered")
        self.assertEqual(list(directory.iterdir()),[])
        destination.write_text("foreign")
        with self.assertRaises(FileExistsError),cli.isolated_registration(metadata):
            self.fail("entered")
        self.assertEqual(destination.read_text(),"foreign")
        self.assertEqual(list(directory.iterdir()),[destination])
        destination.unlink()
        # A foreign replacement after publication is not ours to unlink.
        with cli.isolated_registration(metadata):
            replacement=directory/"foreign.tmp"
            replacement.write_text("replacement")
            os.replace(replacement,destination)
        self.assertEqual(destination.read_text(),"replacement")

    def test_registry_cancel_after_context_entry_and_on_exit(self):
        directory=cli.isolated_registry_dir()
        metadata={"namespace":"vo_vrabcdef-u"+str(os.getuid())}
        for sig in (signal.SIGINT,signal.SIGTERM):
            with CheckCancellation() as cancel:
                with self.assertRaises(CheckInterrupted):
                    with cli.isolated_registration(metadata,cancel=cancel):
                        signal.raise_signal(sig)
                self.assertEqual(list(directory.iterdir()),[])
        real_unlink=Path.unlink
        def during_cleanup(path,*args,**kwargs):
            if path.suffix==".json":
                signal.raise_signal(signal.SIGINT)
            return real_unlink(path,*args,**kwargs)
        with CheckCancellation() as cancel,patch.object(Path,"unlink",during_cleanup):
            with cli.isolated_registration(metadata,cancel=cancel):
                pass
            with self.assertRaises(CheckInterrupted):
                cancel.check()
        self.assertEqual(list(directory.iterdir()),[])


    def test_strict_ascii_live_tiny_final_persists_and_restores_cursor(self):
        group="provider/europe/northern-region/long-parent"
        folder=self.profiles/"wireguard"/group
        folder.mkdir(parents=True)
        for i in range(3):
            (folder/("long-profile-name-"+str(i)+".conf")).write_text("[Peer]\nEndpoint=example.invalid:51820\n")
        source=Path(cli.__file__).parent
        program = """
import sys,time
from unittest.mock import patch
sys.path.insert(0,sys.argv[1])
sys.stdout.reconfigure(encoding='ascii',errors='strict')
sys.stderr.reconfigure(encoding='ascii',errors='strict')
import cli
from check_state import CheckStore,CheckStateError
original=CheckStore.save
def fake_run(argv,*,entries,diagnostic):
    name=argv[1]
    diagnostic['digest']=cli.profile_digest(cli.capture_profile(*entries[name],entries))
    time.sleep(.16)
    return 0
def save(store,name,*args,**kwargs):
    if name.endswith('-1'):
        raise CheckStateError('private fixture')
    if name.endswith('-2'):
        return False
    return original(store,name,*args,**kwargs)
with patch.object(cli,'run',side_effect=fake_run),patch.object(CheckStore,'save',save):
    sys.exit(cli.main(['check','--output','dashboard',sys.argv[2]]))
"""
        master,slave=pty.openpty()
        try:
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",4,24,0,0))
            child=subprocess.Popen([sys.executable,"-c",program,str(source),group],
                                   stdin=slave,stdout=slave,stderr=slave,close_fds=True)
            os.close(slave)
            slave=None
            result=bytearray()
            try:
                until=time.monotonic()+10
                while time.monotonic()<until:
                    if select.select([master],[],[],.2)[0]:
                        try:
                            data=os.read(master,65536)
                        except OSError as exc:
                            if exc.errno==errno.EIO:
                                break
                            raise
                        if not data:
                            break
                        result.extend(data)
                    elif child.poll() is not None:
                        break
                self.assertEqual(child.wait(timeout=3),1,result[-3000:].decode("ascii"))
                output=result.decode("ascii")
                self.assertIn("\x1b[?25l",output)
                self.assertIn("\x1b[?25h",output)
                final=output[output.rfind("\x1b[?25h"):]
                self.assertIn("Check completed",final)
                self.assertIn("3/3 checked",final)
                self.assertIn("3 passed",final)
                self.assertIn("0 failed",final)
                self.assertIn("1 results saved",final)
                self.assertIn("1 save errors",final)
                self.assertIn("1 superseded",final)
                self.assertEqual(set(self.store.read("vpn")),{group+"/long-profile-name-0"})
                self.assertNotIn("private fixture",output)
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait()
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)


    def test_icmp_uses_original_standalone_snapshot_when_source_changes(self):
        path=self.folder/"a.conf"
        original=cli.profile_digest(cli.capture_bytes(path))
        observed=[]
        def resolve(host):
            observed.append(host)
            path.write_text("[Peer]\nEndpoint=changed.invalid:51821\n")
            return "192.0.2.1"
        with patch.object(cli,"resolve_ipv4",side_effect=resolve), \
             patch.object(CheckCancellation,"foreground",return_value=0) as ping:
            self.assertEqual(self.invoke("check","--ping-server","g/a")[0],0)
        self.assertEqual(observed,["example.invalid"])
        self.assertEqual(ping.call_args.args[0][-1],"192.0.2.1")
        row=self.store.read("icmp")["g/a"]
        self.assertEqual((row["kind"],row["digest"],row["outcome"]),("wireguard",original,"PASS"))
        self.assertEqual(self.invoke("list","--ping-server","--stale")[1],"g/a\twireguard\n")

    def test_symlink_exclusion_and_replacement_before_capture(self):
        target=self.folder/"a.conf"
        (self.folder/"link.conf").symlink_to(target)
        catalog=cli.profiles()
        self.assertNotIn("g/link",catalog)
        target.unlink()
        target.symlink_to(self.folder/"b.conf")
        with patch.object(cli,"tunnel_session") as tunnel,self.assertRaises(OSError):
            cli.run(["--isolated","g/a","--","true"],entries=catalog)
        tunnel.assert_not_called()
        self.assertNotIn("g/a",cli.profiles())

    def test_discovery_does_not_swallow_unexpected_classification_errors(self):
        with patch.object(cli,"is_amneziawg",side_effect=ValueError("internal classification error")):
            with self.assertRaisesRegex(ValueError,"internal classification error"):
                cli.profiles()


class EncodingTests(unittest.TestCase):
    def fixture(self,width,height,*,ascii=True):
        buffer=io.BytesIO()
        stream=io.TextIOWrapper(buffer,encoding="ascii" if ascii else "utf-8",errors="strict")
        console=Console(file=stream,width=width,height=height,force_terminal=True,color_system=None,no_color=True,
                        record=True,markup=False,highlight=False)
        opts=SimpleNamespace(color="never",output="plain",verbose=False,no_save=False,ping_server=False)
        name="provider/europe/"+"northern-region/"*4
        targets=tuple(name+f"/subgroup/region/node-{i:04}" for i in range(420))
        d=CheckDisplay(stream,name,targets,True,opts,console=console,clock=lambda:154.0)
        d.started=0
        d.snapshot=Snapshot(completed=144,passed=126,failed=18,active=targets[144],active_since=152.2,
                            recent_pass=tuple(d.display_name(x) for x in targets[134:144]),
                            recent_fail=tuple(d.display_name(x) for x in targets[10:20]),saved=144)
        return d,console,stream

    def test_real_ascii_encoder_long_names(self):
        for width,height in ((120,30),(80,24),(40,12),(30,8)):
            for mode in ("running","completed","interrupted","save-errors"):
                with self.subTest(width=width,height=height,mode=mode):
                    d,c,s=self.fixture(width,height)
                    if mode=="completed":
                        d.snapshot=Snapshot(completed=420,passed=402,failed=18,saved=420,final=True)
                    elif mode!="running":
                        d.snapshot=replace(d.snapshot,active=None,final=True,interrupted=True,
                                           errors=2 if mode=="save-errors" else 0,
                                           superseded=2 if mode=="save-errors" else 0)
                    c.print(d.render())
                    s.flush()
                    s.buffer.getvalue().decode("ascii")
                    s.close()

    def test_full_distinct_group_paths(self):
        names=["provider/europe/northern-region/long-parent/"+n for n in ("finland","sweden")]
        rows=[{"name":n+"/node","type":"WireGuard","status":"UNCHECKED","result":None} for n in names]
        for width in (120,40):
            for summary in (False,True):
                with self.subTest(width=width,summary=summary):
                    d,c,s=self.fixture(width,24,ascii=False)
                    opts=SimpleNamespace(color="never",summary=summary,verbose=False,ping_server=False)
                    render(rows,opts,s,console=c)
                    text=c.export_text()
                    compact="".join(text.split())
                    for n in names:
                        self.assertIn(n,compact)
                    s.close()


    def test_strict_ascii_list_and_summary_full_groups(self):
        names=["provider/europe/northern-region/long-parent/"+n for n in ("finland","sweden")]
        rows=[{"name":n+"/node","type":"WireGuard","status":"UNCHECKED","result":None} for n in names]
        for width in (120,40,30):
            for summary in (False,True):
                for output in ("table","plain"):
                    with self.subTest(width=width,summary=summary,output=output):
                        d,c,s=self.fixture(width,24)
                        opts=SimpleNamespace(color="never",summary=summary,verbose=True,ping_server=False)
                        render(rows,opts,s,console=c,output=output)
                        s.flush()
                        result=s.buffer.getvalue().decode("ascii")
                        compact="".join(result.split())
                        for n in names:
                            self.assertIn(n,compact)
                        s.close()

    def test_compact_final_fallback_for_long_counts(self):
        d,c,s=self.fixture(24,8)
        d.total=9876543210
        d.snapshot=Snapshot(completed=d.total,passed=9876543208,failed=2,saved=9876543207,
                            superseded=1,errors=2,final=True)
        self.assertTrue(d.final_needs_plain())
        d.print_summary(explicit_title=True)
        s.flush()
        result=s.buffer.getvalue().decode("ascii")
        self.assertIn("9876543210/9876543210 checked",result)
        self.assertIn("9876543208 passed",result)
        self.assertIn("9876543207 results saved",result)
        self.assertIn("2 save errors",result)
        self.assertIn("1 superseded",result)
        s.close()


    def test_compact_progress_precedes_elapsed_when_counts_fit_exactly(self):
        d,c,s=self.fixture(30,8)
        d.total=9876543210
        d.snapshot=Snapshot(completed=d.total,passed=9876543208,failed=2,saved=9876543207,
                            superseded=1,errors=2,final=True)
        self.assertFalse(d.final_needs_plain())
        c.print(d.render())
        s.flush()
        result=s.buffer.getvalue().decode("ascii")
        self.assertIn("9876543210/9876543210 checked",result)
        self.assertIn("Errors 2 / Superseded 1",result)
        s.close()
