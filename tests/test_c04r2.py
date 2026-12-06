"""C04R.2 targeted reproductions of CLI, rendering and ownership edge cases."""
import contextlib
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
        self.assertIn("g/b",self.invoke("list","--output","plain","--verbose")[1].replace("g\n","g/"))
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
        real_replace=os.replace
        def interrupt(source,target,*args,**kwargs):
            real_replace(source,target,*args,**kwargs)
            if Path(target)==destination:
                signal.raise_signal(signal.SIGINT)
        with CheckCancellation(),patch.object(cli.os,"replace",side_effect=interrupt):
            with self.assertRaises(CheckInterrupted):
                with cli.isolated_registration(metadata):
                    self.fail("registration did not observe cancellation")
        self.assertFalse(destination.exists())
        self.assertEqual(list(directory.iterdir()),[])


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
        names=["provider/europe/northern-region/"+n for n in ("finland","sweden")]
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
