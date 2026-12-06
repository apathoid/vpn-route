"""C04R.3 CLI ergonomics, bounded final previews and actual terminal resize."""
import contextlib
import errno
import fcntl
import io
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import cli
import subscriptions
from check_control import CheckCancellation
from check_state import CheckStore
from check_display import CheckDisplay, Snapshot
from list_display import render
from rich.console import Console
from rich.cells import cell_len


class CliAliasTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.profiles=self.root/"profiles"
        folder=self.profiles/"wireguard"/"g"
        folder.mkdir(parents=True)
        for name in ("a","b","c"):
            (folder/(name+".conf")).write_text("[Peer]\nEndpoint=example.invalid:51820\n")
        (folder.parent/"g.conf").write_text("[Peer]\nEndpoint=example.invalid:51820\n")
        env=patch.dict(os.environ,{"VPN_ROUTE_PROFILE_DIR":str(self.profiles),
                 "XDG_STATE_HOME":str(self.root/"state"),"VPN_ROUTE_DEBUG_TIMING":"0",
                 "TERM":"xterm-256color"})
        env.start()
        self.addCleanup(env.stop)
        self.store=CheckStore(self.profiles)

    def invoke(self,*args):
        with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            code=cli.main(list(args))
        return code,out.getvalue(),err.getvalue()

    def test_every_alias_parser_equivalent_and_help(self):
        cases={
            "check":[("-g","--group",[]),("-v","--verbose",[]),("-o","--output",["plain"]),
                     ("-c","--color",["never"]),("-C","--no-color",[]),("-p","--ping-server",[]),
                     ("-u","--url",["https://example.invalid/"]),("-t","--timeout",["5"]),
                     ("-s","--shared",[]),("-N","--no-save",[])],
            "list":[("-g","--group",[]),("-v","--verbose",[]),("-o","--output",["tsv"]),
                    ("-c","--color",["always"]),("-C","--no-color",[]),("-p","--ping-server",[]),
                    ("-S","--summary",[]),("-P","--passed",[]),("-F","--failed",[]),
                    ("-U","--unchecked",[]),("-T","--stale",[])],
            "status":[("-s","--shared",[]),("-i","--isolated",[])],
            "run":[("-s","--shared",[]),("-i","--isolated",[]),
                   ("-n","--nss-isolate",[]),("-I","--no-nss-isolate",[])]}
        for cmd,options in cases.items():
            parser=cli.help_parser(cmd)
            positional=["g","app"] if cmd=="run" else ["g"] if cmd in ("check","list") else []
            for short,long,values in options:
                with self.subTest(cmd=cmd,short=short):
                    self.assertEqual(vars(parser.parse_args([short,*values,*positional])),
                                     vars(parser.parse_args([long,*values,*positional])))
                    self.assertIs(parser._option_string_actions[short],parser._option_string_actions[long])
                    self.assertIn(short,parser.format_help())
                    self.assertIn(long,parser.format_help())
        parser=subscriptions.parser()
        for short,long in [("-U","--url-stdin"),("-A","--user-agent"),("-a","--all")]:
            prefix=["update"] if short=="-a" else ["add","g"]
            suffix=["fixture-agent"] if short=="-A" else []
            self.assertEqual(vars(parser.parse_args([*prefix,short,*suffix])),
                             vars(parser.parse_args([*prefix,long,*suffix])))
        self.assertEqual(self.invoke("run","-i","-h")[0],0)
        self.assertEqual(self.invoke("-i","-h")[0],0)

    def test_clusters_values_and_invalid_combinations(self):
        check=cli.help_parser("check")
        self.assertEqual(vars(check.parse_intermixed_args(["-pN","g"])),
                         vars(check.parse_intermixed_args(["--ping-server","--no-save","g"])))
        self.assertEqual(vars(check.parse_intermixed_args(["-sv","-t5","g"])),
                         vars(check.parse_intermixed_args(["--shared","--verbose","--timeout","5","g"])))
        lp=cli.help_parser("list")
        for short,long in [(["-Fv"],["--failed","--verbose"]),(["-gP"],["--group","--passed"])]:
            self.assertEqual(vars(lp.parse_intermixed_args([*short,"g"])),
                             vars(lp.parse_intermixed_args([*long,"g"])))
        for args in (["list","-PF"],["list","-P","-F"],["status","-s","-i"]):
            with self.subTest(args=args), self.assertRaises(SystemExit) as exc:
                self.invoke(*args)
            self.assertEqual(exc.exception.code,2)
        with patch.object(cli,"profiles",side_effect=AssertionError("discovery before validation")):
            for args in (["-p","-u","https://example.invalid/"],["-p","-s"],["-u",""]):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    self.invoke("check",*args,"g")
        self.assertEqual(self.invoke("list","-o","tsv"),self.invoke("list","--output","tsv"))

    def test_short_check_effects_and_no_save(self):
        def probe(argv,*,entries,diagnostic):
            name=argv[1]
            diagnostic["digest"]=cli.profile_digest(cli.capture_profile(*entries[name],entries))
            return 0
        with patch.object(cli,"run",side_effect=probe) as run,patch.object(CheckStore,"read",side_effect=AssertionError("read during check")):
            self.assertEqual(self.invoke("check","-u","https://example.invalid/","-t5","g/a")[0],0)
            self.assertEqual(run.call_args.args[0][-1],"https://example.invalid/")
        self.assertTrue(self.store.read("vpn")["g/a"]["custom_url"])
        before=self.store.read("vpn")
        with patch.object(CheckStore,"__init__",side_effect=AssertionError("no-save store")), \
             patch.object(cli,"resolve_ipv4",return_value="192.0.2.1"), \
             patch.object(CheckCancellation,"foreground",return_value=0):
            self.assertEqual(self.invoke("check","-pN","g/a")[0],0)
        self.assertEqual(self.store.read("vpn"),before)
        self.assertEqual(self.store.read("icmp"),{})

    def test_run_boundary_implicit_and_explicit(self):
        for prefix in (["run","-i","-n"],["-i","-n"],["run","--isolated","--nss-isolate"]):
            with self.subTest(prefix=prefix), \
                 patch.object(cli,"tunnel_session",return_value=contextlib.nullcontext({"namespace":"fixture"})), \
                 patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
                 patch.object(cli,"app_command",side_effect=lambda app,*a,**k:app) as command, \
                 patch.object(cli,"run_user_application",return_value=27) as app:
                self.assertEqual(self.invoke(*prefix,"g/a","--","firefox","-P","personal","-i","--help")[0],27)
                command.assert_called_once_with(["firefox","-P","personal","-i","--help"],True,composite=False)
                app.assert_called_once_with("fixture",["firefox","-P","personal","-i","--help"])
        with patch.object(cli,"app_command",side_effect=lambda app,*a,**k:app) as command, \
             patch.object(cli,"tunnel_session",return_value=contextlib.nullcontext({"namespace":"fixture"})), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"run_user_application",return_value=0):
            self.assertEqual(self.invoke("-i","-n","-I","g/a","firefox","-s")[0],0)
            command.assert_called_once_with(["firefox","-s"],False,composite=False)

    def test_completion_aliases_clusters_values_and_application(self):
        def values(*args):
            return [x[1] for x in cli.completion_suggestions(list(args))]
        for cmd,flags in [("check",("-g","--group","-u","--url","-N","--no-save")),
                          ("list",("-P","--passed","-o","--output","-S","--summary")),
                          ("run",("-i","--isolated","-n","--nss-isolate")),
                          ("status",("-i","--isolated","-s","--shared"))]:
            self.assertTrue(set(flags)<=set(values(cmd)))
        self.assertEqual(values("check","-o"),["auto","dashboard","plain"])
        self.assertEqual(values("list","-c"),["auto","always","never"])
        for flag in ("-t","-u","-vt"):
            self.assertEqual(cli.completion_suggestions(["check",flag])[0][0],"argument")
        for words in [("list","-gP","g"),("list","--group","--passed","g")]:
            result=values(*words)
            self.assertTrue({"a","b","c"}<=set(result))
            self.assertFalse({"-g","--group","-P","--passed"}&set(result))
        self.assertIn("a",values("check","-t5","g"))
        self.assertIn("a",values("check","-uhttps://example.invalid/","g"))
        self.assertNotIn("--isolated",values("run","-i"))
        self.assertEqual(cli.completion_suggestions(["-i","g/a","--"])[0][0],"program")
        self.assertEqual(cli.completion_suggestions(["run","-i","g/a","--","firefox","-P"])[0][0],"argument")
        self.assertEqual(cli.completion_suggestions(["subscription","add","-A"])[0][0],"argument")
        self.assertNotIn("--url-stdin",values("subscription","add","-U"))
        self.assertNotIn("--all",values("subscription","update","-a"))
        for cmd in ("gc","stop","subscription"):
            self.assertTrue({"-h","--help"}<=set(values(cmd)))

    def test_subscription_update_and_add_alias_effects(self):
        with patch.object(subscriptions.SubscriptionStore,"names",return_value=["one","two"]), \
             patch.object(subscriptions,"synchronize",return_value="ok") as sync:
            self.assertEqual(self.invoke("subscription","update","-a")[0],0)
            self.assertEqual([x.args[1] for x in sync.call_args_list],["one","two"])
        with patch.object(subscriptions,"read_url",return_value="https://example.invalid/feed") as url, \
             patch.object(subscriptions,"synchronize",return_value="ok") as sync:
            self.assertEqual(self.invoke("subscription","add","new","-U","-A","fixture-agent")[0],0)
            url.assert_called_once_with(True)
            self.assertEqual(sync.call_args.kwargs["user_agent"],"fixture-agent")


    def test_final_hint_respects_forced_group_and_icmp(self):
        def probe(argv,*,entries,diagnostic):
            name=argv[1]
            diagnostic["digest"]=cli.profile_digest(cli.capture_profile(*entries[name],entries))
            return 0
        with patch("check_display.CheckDisplay",wraps=CheckDisplay) as display, \
             patch.object(cli,"run",side_effect=probe), \
             patch.object(CheckStore,"read",side_effect=AssertionError("final display read state")):
            self.assertEqual(self.invoke("check","-g","g")[0],0)
            self.assertEqual(display.call_args.kwargs["hint"],"vpn-route list -gP g")
            self.assertEqual(self.invoke("check","g")[0],0)
            self.assertEqual(display.call_args.kwargs["hint"],"vpn-route list -P g")
            with patch.object(cli,"resolve_ipv4",return_value="192.0.2.1"), \
                 patch.object(CheckCancellation,"foreground",return_value=0):
                self.assertEqual(self.invoke("check","-gp","g")[0],0)
                self.assertEqual(display.call_args.kwargs["hint"],"vpn-route list -gpP g")

    def test_status_short_flags_select_actual_mode(self):
        with patch.object(cli,"show_status",return_value=0) as show:
            self.assertEqual(self.invoke("status","-s")[0],0)
            show.assert_called_once_with("shared")
            show.reset_mock()
            self.assertEqual(self.invoke("status","-i")[0],0)
            show.assert_called_once_with("isolated")


class TerminalStream(io.TextIOWrapper):
    def isatty(self):
        return True


class RenderTests(unittest.TestCase):
    def setUp(self):
        env=patch.dict(os.environ,{"TERM":"xterm-256color","VPN_ROUTE_DEBUG_TIMING":"0"})
        env.start()
        self.addCleanup(env.stop)

    def fixture(self,width,height,*,ascii=False,mode="dashboard",ping=False,no_save=False):
        stream=TerminalStream(io.BytesIO(),encoding="ascii" if ascii else "utf-8",errors="strict")
        self.addCleanup(stream.close)
        c=Console(file=stream,width=width,height=height,force_terminal=True,color_system=None,no_color=True,
                  record=True,markup=False,highlight=False)
        opts=SimpleNamespace(color="never",output=mode,verbose=False,no_save=no_save,ping_server=ping)
        names=tuple(f"g/node-{i:04}" for i in range(420))
        d=CheckDisplay(stream,"g",names,True,opts,console=c,clock=lambda:522.0,hint="vpn-route list -P g")
        d.started=0
        d.snapshot=Snapshot(completed=144,passed=126,failed=18,active=names[144],active_since=520.2,
                            recent_pass=tuple(f"passed-{i:02}" for i in range(10)),
                            recent_fail=tuple(f"failed-{i:02}" for i in range(10)),saved=144)
        return d,c,stream

    def frame(self,d,c):
        c.print(d.render())
        result=c.export_text()
        lines=result.splitlines()
        self.assertFalse(lines[0].strip(),result)
        self.assertTrue(lines[1].strip(),result)
        self.assertLessEqual(len(lines),c.height,result)
        self.assertTrue(all(cell_len(line)<=min(c.width,160) for line in lines),result)
        if c.width>=60:
            self.assertTrue(all(line.startswith("  ") for line in lines if line.strip()),result)
        return result

    def test_unified_final_previews_and_geometry(self):
        for width,height in ((30,8),(40,12),(60,20),(80,24),(120,30),(160,40),(200,40),(240,50),(320,60)):
            for mode in ("running","completed","interrupted","no-save","errors","superseded"):
                with self.subTest(width=width,height=height,mode=mode):
                    d,c,s=self.fixture(width,height,ascii=width in (40,240),no_save=mode=="no-save")
                    if mode not in ("running","interrupted"):
                        d.snapshot=replace(d.snapshot,completed=420,passed=356,failed=64,active=None,final=True,
                                           saved=0 if mode=="no-save" else 418 if mode in ("errors","superseded") else 420,
                                           errors=2 if mode=="errors" else 0,superseded=2 if mode=="superseded" else 0,
                                           ended_at=522)
                    elif mode=="interrupted":
                        d.snapshot=replace(d.snapshot,active=None,final=True,interrupted=True,ended_at=522)
                    result=self.frame(d,c)
                    self.assertNotIn("VPN connectivity",result)
                    self.assertNotIn("vpn-route · Checking",result)
                    if mode=="running":
                        self.assertIn("Checking g",result)
                    elif mode=="interrupted":
                        self.assertIn("Check interrupted",result)
                        self.assertIn("276",result)
                        if width>=80:
                            self.assertIn("node-0144",result)
                            self.assertIn("+266 more",result)
                    else:
                        self.assertIn("Check completed",result)
                        self.assertIn("356",result)
                        self.assertIn("64",result)
                        self.assertNotIn("Waiting (",result)
                        self.assertNotIn("Ctrl+C to stop",result)
                    if width>=80:
                        for i in range(10):
                            self.assertIn(f"passed-{i:02}",result)
                            self.assertIn(f"failed-{i:02}",result)
                        if mode not in ("running","interrupted"):
                            self.assertIn("+346 more",result)
                            self.assertIn("+54 more",result)
                    if mode=="no-save":
                        self.assertIn("Results not saved",result)
                        self.assertNotIn("vpn-route list",result)
                    if mode in ("errors","superseded"):
                        self.assertIn("error" if mode=="errors" else "superseded",result.lower())
                        self.assertNotIn("vpn-route list",result)
                    s.flush()

    def test_tiny_completed_previews_when_height_permits(self):
        d,c,_=self.fixture(30,8,no_save=True)
        d.snapshot=replace(d.snapshot,completed=420,passed=356,failed=64,active=None,final=True,saved=0)
        result=self.frame(d,c)
        self.assertIn("passed-09",result)
        self.assertIn("failed-09",result)
        self.assertIn("+355 more",result)
        self.assertIn("+63 more",result)
        self.assertIn("Results not saved",result)

    def test_counter_positions_stable_and_left_aligned(self):
        positions=[]
        for width in (80,120,160,240,320):
            d,c,_=self.fixture(width,30)
            result=self.frame(d,c)
            header=next(line for line in result.splitlines() if all(x in line for x in ("Checking","Passed","Failed","Waiting","Total")))
            positions.append([header.index(x) for x in ("Checking","Passed","Failed","Waiting","Total")])
        self.assertTrue(all(p==positions[0] for p in positions),positions)
        self.assertLess(positions[0][-1],50)

    def test_single_and_three_member_final_actual_bounded_outcomes(self):
        for outcomes in ((0,),(22,),(0,22,0),(0,0,0),(22,22,22)):
            with self.subTest(outcomes=outcomes):
                d,c,_=self.fixture(120,30,no_save=True)
                d.targets=tuple(f"g/node-{i}" for i in range(len(outcomes)))
                d.total=len(outcomes)
                d.snapshot=Snapshot()
                d.dashboard=True
                for name,code in zip(d.targets,outcomes):
                    d.begin(name)
                    d.finish(name,code,.1)
                d.snapshot=replace(d.snapshot,final=True,ended_at=522)
                result=self.frame(d,c)
                self.assertIn(f"Passed ({outcomes.count(0)})",result)
                self.assertIn(f"Failed ({len(outcomes)-outcomes.count(0)})",result)
                for i in range(len(outcomes)):
                    self.assertIn(f"node-{i}",result)
                self.assertNotIn("vpn-route list",result)
                self.assertIn("Results not saved",result)

    def test_elapsed_frozen_and_last_ten_actual_finishes(self):
        d,c,_=self.fixture(120,30)
        clock=[522.]
        d.clock=lambda:clock[0]
        d.snapshot=Snapshot()
        d.dashboard=True
        for i,name in enumerate(d.targets):
            d.finish(name,0 if i%2 else 1,.01,saved=True)
        d.snapshot=replace(d.snapshot,final=True,ended_at=d.clock())
        clock[0]+=300
        result=self.frame(d,c)
        self.assertIn("08m 42s",result)
        self.assertEqual(len(d.passes),10)
        self.assertEqual(len(d.failures),10)
        self.assertEqual(result.count("+200 more"),2)
        for i in range(400,420):
            self.assertIn(f"node-{i:04}",result)
        self.assertNotIn("node-0399",result)

    def test_interactive_list_and_plain_geometry_no_machine_padding(self):
        rows=[{"name":"provider/long-region/"+str(i),"type":"WireGuard","status":"UNCHECKED","result":None} for i in range(3)]
        for width in (40,120,240,320):
            for output,summary in (("table",False),("table",True),("plain",False),("plain",True)):
                d,c,s=self.fixture(width,40,ascii=True)
                opts=SimpleNamespace(color="never",summary=summary,verbose=True,ping_server=True)
                render(rows,opts,s,console=c,output=output)
                result=c.export_text()
                lines=result.splitlines()
                self.assertFalse(lines[0].strip())
                self.assertTrue(lines[1].strip())
                self.assertIn("ICMP",result)
                self.assertNotIn("VPN profiles",result)
                self.assertNotIn("Last check: VPN connectivity",result)
                self.assertTrue(all(cell_len(line)<=min(160,width) for line in lines),result)
                if width>=60:
                    self.assertTrue(all(line.startswith("  ") for line in lines if line.strip()))
        d,c,_=self.fixture(240,40,mode="plain")
        d.targets=("g/a",)
        d.total=1
        d.snapshot=Snapshot()
        with d:
            d.finish("g/a",0,.1,saved=True)
            d.end()
        result=c.export_text().splitlines()
        self.assertFalse(result[0].strip())
        self.assertTrue(all(line.startswith("  ") for line in result[1:] if line.strip()))
        stream=io.StringIO()
        c=Console(file=stream,width=24,record=True)
        render(rows,SimpleNamespace(color="never",summary=False,verbose=False,ping_server=False),stream,console=c,output="plain")
        self.assertTrue(c.export_text().startswith("3 profiles"))
        self.assertIn("provider/long-region",stream.getvalue())

    def test_actual_live_resize_paths(self):
        # Actual production Live with a controlled outcome source; no VPN or
        # persistence. Parent resizes the real PTY at barriers between frames.
        program=r"""
import os,sys,time,signal
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0,sys.argv[1])
from check_display import CheckDisplay
from check_control import CheckCancellation,CheckInterrupted
root=Path(sys.argv[2]); mode=sys.argv[3]
sys.stderr.reconfigure(encoding='ascii' if sys.argv[4]=='ascii' else 'utf-8',errors='strict')
opts=SimpleNamespace(color='never',output='dashboard',verbose=False,no_save=True,ping_server=False)
names=tuple(f'g/node-{i:02}' for i in range(3))
d=CheckDisplay(sys.stderr,'g',names,True,opts)
with CheckCancellation() as cancel:
    with d:
        try:
            d.begin(names[0]);d.finish(names[0],0,.1)
            d.begin(names[1]);d.finish(names[1],1,.1)
            d.begin(names[2])
            (root/'active').touch()
            while not (root/'release').exists():
                time.sleep(.025)
            d.finish(names[2],0,.1)
            d.end()
        except CheckInterrupted as exc:
            with cancel.defer():
                d.end(interrupted=True)
            sys.exit(128+exc.signum)
"""
        paths=[(((80,24),(240,50),(80,24)),None,"utf-8"),
               (((120,30),(320,60),(40,12)),signal.SIGINT,"ascii"),
               (((40,12),(160,40)),None,"ascii"),
               (((240,50),(30,8)),signal.SIGTERM,"utf-8")]
        for sizes,sig,encoding in paths:
            with self.subTest(sizes=sizes,sig=sig,encoding=encoding), tempfile.TemporaryDirectory() as temp:
                root=Path(temp)
                master,slave=pty.openpty()
                child=None
                data=bytearray()
                def resize(width,height):
                    fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack("HHHH",height,width,0,0))
                def drain(seconds):
                    until=time.monotonic()+seconds
                    while time.monotonic()<until:
                        if select.select([master],[],[],.05)[0]:
                            try:
                                chunk=os.read(master,65536)
                            except OSError as exc:
                                if exc.errno==errno.EIO:
                                    return
                                raise
                            if not chunk:
                                return
                            data.extend(chunk)
                try:
                    resize(*sizes[0])
                    child=subprocess.Popen([sys.executable,"-c",program,str(Path(cli.__file__).parent),
                                            temp,"cancel" if sig else "complete",encoding],
                                           stdin=slave,stdout=slave,stderr=slave,close_fds=True)
                    os.close(slave);slave=None
                    limit=time.monotonic()+5
                    while not (root/"active").exists() and time.monotonic()<limit:
                        drain(.1)
                    self.assertTrue((root/"active").exists())
                    drain(.35)
                    for size in sizes[1:]:
                        resize(*size);drain(.4)
                    if sig:
                        os.kill(child.pid,sig)
                    else:
                        (root/"release").touch()
                    drain(.6)
                    self.assertEqual(child.wait(timeout=5),128+sig if sig else 0)
                    drain(.2)
                    result=data.decode(encoding)
                    self.assertIn("Check interrupted" if sig else "Check completed",result)
                    self.assertIn("Results not saved",result)
                    self.assertEqual(result.count("\x1b[?25l"),1)
                    self.assertEqual(result.count("\x1b[?25h"),1)
                    self.assertNotIn("Check completed" if sig else "Check interrupted",result)
                    self.assertNotIn("results saved",result)
                    # No second final plain summary after cursor restoration.
                    tail=result.split("\x1b[?25h",1)[1]
                    self.assertNotIn("Check interrupted" if sig else "Check completed",tail)
                    self.assertNotIn("Traceback",result)
                    self.assertNotIn("VPN connectivity",result)
                    # Final visible composition includes both categories on
                    # the non-tiny paths, with no second plain summary.
                    if sizes[-1][0]>=40:
                        final=result[result.rfind("Check interrupted" if sig else "Check completed"):]
                        self.assertIn("node-00",final)
                        self.assertIn("node-01",final)
                    self.assertNotIn("VPN_ROUTE",result)
                finally:
                    if child is not None and child.poll() is None:
                        child.kill();child.wait()
                    os.close(master)
                    if slave is not None:
                        os.close(slave)
