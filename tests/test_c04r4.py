"""C04R.4 compiler fault boundaries and presentation regressions."""
import contextlib
from dataclasses import replace
import errno
import fcntl
import io
import json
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
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import cli
import proxy_composite_contract as proxy
from check_state import CheckStore
from check_display import CheckDisplay, Snapshot, console_for, preview_name
from list_display import render
from rich.cells import cell_len
from rich.console import Console

WG = """[Interface]
PrivateKey = MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.10.0.2/24
DNS = 10.20.0.53
[Peer]
PublicKey = MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0
Endpoint = work.example:51820
"""


class CompilerTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.profiles=self.root/"profiles"
        for directory in ("wireguard/g","routes/g","proxy"):
            (self.profiles/directory).mkdir(parents=True)
        for name in ("a","c","d"):
            (self.profiles/"wireguard/g"/(name+".conf")).write_text(WG)
        (self.profiles/"wireguard/work.conf").write_text(WG)
        self.dependency=self.profiles/"proxy/personal.json"
        self.valid_proxy={"type":"trojan","server":"home.example","server_port":443,
                          "password":"synthetic-private-fixture","tls":{"enabled":True}}
        self.dependency.write_text(json.dumps(self.valid_proxy))
        self.policy={"version":1,"connections":{"work":"work","personal":"personal"},
                     "routing":{"default":"personal","rules":[{"via":"work","destinations":["10.20.0.0/16"]}]},
                     "dns":{"default_servers":["1.1.1.1"],"rules":[{"via":"work","suffixes":["company.internal"],
                                                                    "servers":["10.20.0.53"]}]}}
        self.path=self.profiles/"routes/g/b-composite.json"
        self.save()
        runtime=self.root/"runtime"
        runtime.mkdir(mode=0o700)
        env=patch.dict(os.environ,{"VPN_ROUTE_PROFILE_DIR":str(self.profiles),"VPN_ROUTE_BWRAP_BIN":"/fixture/bwrap",
                                   "XDG_RUNTIME_HOME":str(runtime),"XDG_RUNTIME_DIR":str(runtime),
                                   "XDG_STATE_HOME":str(self.root/"state"),"VPN_ROUTE_DEBUG_TIMING":"0",
                                   "TERM":"xterm-256color"})
        env.start()
        self.addCleanup(env.stop)
        # The production tunnel_session sets umask; restore it after the fixture.
        old=os.umask(0o077)
        self.addCleanup(os.umask,old)
        self.store=CheckStore(self.profiles)
        self.native=[]
        self.original_tunnel=cli.tunnel_session

    def save(self):
        self.path.write_text(json.dumps(self.policy))

    def resolve(self,host):
        return {"work.example":"192.0.2.1","home.example":"192.0.2.2"}[host]

    @contextlib.contextmanager
    def tunnel(self,name,kind,src,owner,**kwargs):
        # Execute the actual composite compiler via the normal tunnel entry,
        # but stub the independent healthy WG runtime.
        if kind=="composite":
            with self.original_tunnel(name,kind,src,owner,**kwargs) as session:
                self.fail("invalid composite reached native tunnel readiness")
                yield session
        else:
            self.native.append(name)
            yield {"namespace":"fixture"}

    def invoke(self,*args):
        self.native.clear()
        with patch.object(cli,"composite_module",wraps=cli.composite_module) as compiler, \
             patch.object(cli,"tunnel_session",side_effect=self.tunnel), \
             patch.object(cli,"resolve_ipv4",side_effect=self.resolve), \
             patch.object(cli,"proxy_contract_module",return_value=proxy), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"session_alive",return_value=True), \
             patch.object(cli,"app_command",side_effect=lambda app,*a,**kw:app), \
             patch.object(cli,"run_user_application",return_value=0) as app, \
             patch.object(cli.subprocess,"Popen",side_effect=AssertionError("invalid native launch")) as guardian, \
             contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()) as output:
            status=cli.main(list(args))
            guardian.assert_not_called()
            compiler.assert_called_once()
            self.assertEqual(app.call_count,len(self.native))
        return status,output.getvalue()

    def assert_failed_group(self):
        entries=cli.profiles()
        expected=cli.profile_digest(cli.capture_profile(*entries["g/b-composite"],entries))
        status,output=self.invoke("check","g")
        self.assertEqual(status,1)
        self.assertEqual(self.native,["g/a","g/c","g/d"])
        self.assertIn("4/4 checked",output)
        self.assertIn("3 passed",output)
        self.assertIn("1 failed",output)
        self.assertNotIn("synthetic-private-fixture",output)
        self.assertNotIn("Traceback",output)
        rows=self.store.read("vpn")
        self.assertEqual(set(rows),{"g/a","g/b-composite","g/c","g/d"})
        row=rows["g/b-composite"]
        self.assertEqual((row["outcome"],row["kind"],row["digest"]),("FAIL","composite",expected))
        self.assertEqual(row["exit_code"],1)
        for name in ("g/a","g/c","g/d"):
            self.assertEqual(rows[name]["outcome"],"PASS")
        return output

    def test_invalid_default_types_group_continues(self):
        for value in ([],{},7,None,"nonexistent"):
            with self.subTest(value=value):
                self.policy["routing"]["default"]=value
                self.save()
                self.assert_failed_group()

    def test_invalid_dns_rule_via_group_continues(self):
        for value in ([], {}, None, 7, True, "nonexistent"):
            with self.subTest(value=value):
                self.policy["dns"]["rules"][0]["via"]=value
                self.save()
                output=self.assert_failed_group()
                self.assertIn("g/b-composite: Composite profile: invalid DNS rule",output)

    def test_dns_rule_via_compiler_reason_and_valid_policy(self):
        # Use the same real compiler and captured dependencies as tunnel_session.
        def compile_captured(work):
            entries=cli.profiles()
            captured=cli.capture_profile(*entries["g/b-composite"],entries)
            return cli.composite_module().compile_policy(
                captured,captured.dependencies,work,self.resolve,
                adapters={"proxy":cli.compile_composite_proxy})
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            work=Path(directory)
            for value in ([], {}, None, 7, True, "nonexistent"):
                with self.subTest(value=value):
                    self.policy["dns"]["rules"][0]["via"]=value
                    self.save()
                    with self.assertRaisesRegex(ValueError,r"^Composite profile: invalid DNS rule$"):
                        compile_captured(work)
                    self.assertFalse((work/"composite.json").exists())
            self.policy["dns"]["rules"][0]["via"]="work"
            self.save()
            path,manifest=compile_captured(work)
            self.assertTrue(path.is_file())
            self.assertEqual(manifest["dns"],self.policy["dns"])
            self.assertEqual(manifest["default"],"personal")
            self.assertEqual(manifest["split"],"work")
            # Independently exercise the exact DNS contract loaded by root.
            import composite_privileged
            config=json.loads(Path(manifest["connections"]["personal"]["config"]).read_text())
            normalize=composite_privileged.dns_contract_module().normalize_policy
            args=(manifest["connections"],manifest["default"],manifest["split"],manifest["routes"])
            for value in ([], {}, None, 7, True, "nonexistent"):
                with self.subTest(root_contract_via=value):
                    invalid=json.loads(json.dumps(manifest["dns"]))
                    invalid["rules"][0]["via"]=value
                    with self.assertRaisesRegex(ValueError,r"^invalid DNS rule$"):
                        normalize(invalid,*args,proxy_configs={"personal":config})
            normalized,paths=normalize(manifest["dns"],*args,proxy_configs={"personal":config})
            self.assertEqual(normalized,manifest["dns"])
            self.assertEqual(paths,{"1.1.1.1":"personal","10.20.0.53":"work"})

    def test_adjacent_composite_validation_shapes_group_continues(self):
        original=json.dumps(self.policy)
        for section,field,values in (
            ("routing","rules",([],{},None,[{"via":"work","destinations":[[]]}])),
            ("dns","default_servers",([[]],[{}],[{"transport":"doh","url":[],"bootstrap_ip":"1.1.1.1"}])),
            ("dns","rules",([[]],[{"via":"work","suffixes":[{}],"servers":["10.20.0.53"]}],
                            [{"via":"work","suffixes":["company.internal"],"servers":[None]}])),
        ):
            for value in values:
                with self.subTest(section=section,field=field,value=value):
                    self.policy=json.loads(original)
                    self.policy[section][field]=value
                    self.save()
                    self.assert_failed_group()
        self.policy=json.loads(original)
        self.save()
        for changes in (
            {"network":[[]]}, {"_vpn_route":{"endpoint_network":{}}},
            {"tls":{"enabled":True,"utls":[]}}, {"transport":{"type":[]}},
            {"transport":{"type":"ws","headers":{"Host":[{}]}}},
            {"multiplex":{"brutal":[]}},
        ):
            with self.subTest(changes=changes):
                self.dependency.write_text(json.dumps(dict(self.valid_proxy,**changes)))
                self.assert_failed_group()

    def test_proxy_json_errors_and_parser_recursion(self):
        for value in (b'{"password":"synthetic-private-fixture",',b'\xff',
                      b'{"type":"trojan","type":"vless"}'):
            with self.subTest(value=value):
                self.dependency.write_bytes(value)
                self.assert_failed_group()
        self.dependency.write_text(json.dumps(self.valid_proxy))
        with patch.object(proxy,"strict_json",side_effect=RecursionError("synthetic-private-fixture")):
            self.assert_failed_group()

    def test_invalid_proxy_shapes_group_continues(self):
        for value in (dict(self.valid_proxy,type=[]),dict(self.valid_proxy,type={}),
                      dict(self.valid_proxy,transport={"type":"ws","headers":[]}),
                      dict(self.valid_proxy,transport={"type":"ws","headers":None})):
            with self.subTest(value=value):
                self.dependency.write_text(json.dumps(value))
                self.assert_failed_group()

    def test_deepcopy_recursion_is_local(self):
        with patch.object(proxy.copy,"deepcopy",side_effect=RecursionError("synthetic-private-fixture")):
            self.assert_failed_group()

    def test_cancellation_and_unexpected_errors_propagate(self):
        for sig in (signal.SIGINT,signal.SIGTERM):
            with self.subTest(sig=sig),patch.object(proxy,"strict_json",side_effect=lambda data: signal.raise_signal(sig)):
                status,output=self.invoke("check","g")
                self.assertEqual(status,128+sig)
                self.assertIn("Check interrupted",output)
                self.assertEqual(self.native,["g/a"])
                self.assertEqual(set(self.store.read("vpn")),{"g/a"})
        for error in (TypeError("internal defect"),RuntimeError("internal defect")):
            with self.subTest(error=error),patch.object(proxy,"prepare_outbound",side_effect=error):
                with self.assertRaises(type(error)):
                    self.invoke("check","g")


class TTYStream(io.TextIOWrapper):
    def isatty(self):
        return True


class PresentationTests(unittest.TestCase):
    def setUp(self):
        env=patch.dict(os.environ,{"TERM":"xterm-256color","VPN_ROUTE_DEBUG_TIMING":"0"})
        env.start()
        self.addCleanup(env.stop)

    def fixture(self,width,height=30,*,ascii=False,output="dashboard"):
        stream=TTYStream(io.BytesIO(),encoding="ascii" if ascii else "utf-8",errors="strict")
        self.addCleanup(stream.close)
        console=Console(file=stream,width=width,height=height,force_terminal=True,
                        color_system=None,no_color=True,record=True,markup=False,highlight=False)
        opts=SimpleNamespace(color="never",output=output,verbose=False,no_save=False,
                             ping_server=False,summary=False)
        names=tuple(f"g/europe/northern-region/long-parent/server-{i:03d}" for i in range(420))
        d=CheckDisplay(stream,"g",names,True,opts,console=console,clock=lambda:154.0)
        d.started=0
        d.snapshot=Snapshot(completed=144,passed=126,failed=18,active=names[144],
                            active_since=152.2,
                            recent_pass=tuple(d.display_name(n) for n in names[134:144]),
                            recent_fail=tuple(d.display_name(n) for n in names[10:20]),saved=144)
        return d,console,stream,opts

    def test_group_headers_fit_exactly_or_wrap_without_loss(self):
        stats="1 profiles · 1 unchecked"
        for width in (40,60,80,120,160,240,320):
            content=min(width,160)-(4 if width>=60 else 2)
            for length in (6,content-len(stats)-2,content-len(stats)-1,content+7):
                with self.subTest(width=width,length=length):
                    name=("nested/"+"region/"*30)[:length]
                    if name.endswith("/"):
                        name=name[:-1]+"x"
                    d,c,s,opts=self.fixture(width)
                    rows=[{"name":name+"/node","type":"WireGuard","status":"UNCHECKED","result":None}]
                    render(rows,opts,s,console=c)
                    output=c.export_text()
                    lines=output.splitlines()
                    self.assertTrue(all(cell_len(line)<=min(width,160) for line in lines))
                    self.assertIn(name,"".join(output.split()))
                    self.assertIn("1profiles·1unchecked","".join(output.split()))
                    fits=cell_len(name)+cell_len(stats)+2<=content
                    self.assertEqual(any(name in line and stats in line for line in lines),fits,output)

    def test_long_preview_suffixes_preserved_all_categories(self):
        for ascii in (False,True):
            for state in ("running","completed","interrupted"):
                with self.subTest(ascii=ascii,state=state):
                    d,c,s,_=self.fixture(80,24,ascii=ascii)
                    if state=="completed":
                        d.snapshot=replace(d.snapshot,completed=420,passed=356,failed=64,
                                           recent_pass=tuple(d.display_name(n) for n in d.targets[400:410]),
                                           recent_fail=tuple(d.display_name(n) for n in d.targets[410:420]),
                                           saved=420,active=None,final=True)
                    elif state=="interrupted":
                        d.snapshot=replace(d.snapshot,active=None,final=True,interrupted=True)
                    c.print(d.render())
                    result=c.export_text()
                    for i in (range(400,420) if state=="completed" else range(134,144)):
                        self.assertIn(f"server-{i:03d}",result)
                    if state!="completed":
                        for i in range(10,20):
                            self.assertIn(f"server-{i:03d}",result)
                        self.assertIn("server-145" if state=="running" else "server-144",result)
                    self.assertIn("..." if ascii else "…",result)
                    self.assertTrue(all(cell_len(line)<=80 for line in result.splitlines()))
                    s.flush()
                    s.buffer.getvalue().decode("ascii" if ascii else "utf-8")

    def test_dumb_tty_geometry_without_live_and_machine_output_unchanged(self):
        with patch.dict(os.environ,{"TERM":"dumb"}):
            d,c,s,opts=self.fixture(240,40,ascii=True)
            self.assertFalse(d.dashboard)
            self.assertTrue(d.interactive)
            d.targets=("g/a",)
            d.total=1
            d.snapshot=Snapshot()
            with d:
                d.begin("g/a")
                d.finish("g/a",0,.1,saved=True)
                d.end()
            result=c.export_text()
            self.assertIn("Dashboard unavailable; using plain output",result)
            self.assertTrue(all(line.startswith("  ") for line in result.splitlines() if line.strip()))
            self.assertTrue(all(cell_len(line)<=160 for line in result.splitlines()))
            self.assertNotIn("\x1b[?25",result)
            rows=[{"name":"group/a","type":"WireGuard","status":"UNCHECKED","result":None}]
            render(rows,opts,s,console=c)
            result=c.export_text()
            self.assertFalse(result.splitlines()[0].strip())
            self.assertIn("group",result)
            self.assertTrue(all(line.startswith("  ") for line in result.splitlines() if line.strip()))
            self.assertTrue(all(cell_len(line)<=160 for line in result.splitlines()))

    def test_warning_complete_safe_and_same_geometry(self):
        d,c,s,_=self.fixture(80,24,ascii=True)
        message="Result save failed; commit outcome may be unconfirmed"
        d.warn(message)
        text=c.export_text()
        self.assertIn("  vpn-route: "+message,text)
        self.assertTrue(all(cell_len(line)<=80 for line in text.splitlines()))
        d.warn("private marker \u2603")
        s.flush()
        self.assertIn(r"\u2603",s.buffer.getvalue().decode("ascii"))
        # The full warning survives wrapping, not truncation.
        d,c,_,_=self.fixture(40,12)
        d.warn(message)
        self.assertEqual("".join(c.export_text().split()),"".join(("vpn-route: "+message).split()))

    def test_render_samples_geometry_once(self):
        d,c,_,_=self.fixture(240,40)
        from check_display import display_geometry
        with patch("check_display.display_geometry",wraps=display_geometry) as geometry:
            c.print(d.render())
            self.assertEqual(geometry.call_count,1)
            self.assertEqual(max(map(cell_len,c.export_text().splitlines())),160)
            c.width=40
            c.height=12
            c.print(d.render())
            self.assertEqual(geometry.call_count,2)
            result=c.export_text().splitlines()
            self.assertLessEqual(max(map(cell_len,result)),40)
            self.assertLessEqual(len(result),12)

    def test_preview_suffix_when_basename_exceeds_width(self):
        for unicode in (True,False):
            for width in range(1,30):
                a=preview_name("europe/long-common-name-001",width,unicode)
                b=preview_name("europe/long-common-name-002",width,unicode)
                self.assertLessEqual(cell_len(a),width)
                self.assertLessEqual(cell_len(b),width)
                self.assertNotEqual(a,b)
                self.assertTrue(a.endswith("1"))
                self.assertTrue(b.endswith("2"))
                if not unicode:
                    a.encode("ascii")
                    b.encode("ascii")
        self.assertEqual(preview_name("g/node",20,True),"g/node")

    def test_live_warning_and_save_failure_final_frame(self):
        d,c,s,_=self.fixture(120,30,ascii=True)
        d.targets=("g/a","g/b")
        d.total=2
        d.snapshot=Snapshot()
        message="Result save failed; commit outcome may be unconfirmed"
        with d:
            d.begin("g/a")
            d.warn(message)
            d.finish("g/a",0,.1,error=True)
            d.begin("g/b")
            d.finish("g/b",1,.1,saved=True)
            d.end()
        s.flush()
        result=s.buffer.getvalue().decode("ascii")
        self.assertIn("  vpn-route: "+message,result)
        self.assertIn("Check completed",result)
        self.assertIn("1 save errors",result)
        self.assertIn("Passed (1)",result)
        self.assertIn("Failed (1)",result)
        self.assertEqual(result.count("\x1b[?25l"),1)
        self.assertEqual(result.count("\x1b[?25h"),1)
        self.assertNotIn("Check completed",result.split("\x1b[?25h",1)[1])

    def test_dumb_console_actual_dimensions_and_explicit_color(self):
        master,slave=pty.openpty()
        try:
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",40,240,0,0))
            with os.fdopen(os.dup(slave),"w",encoding="ascii",errors="strict") as stream, \
                 patch.dict(os.environ,{"TERM":"dumb"}):
                for color in ("auto","always","never"):
                    c=console_for(stream,color)
                    self.assertEqual(c.width,240)
                    self.assertEqual(c.height,40)
                    d=CheckDisplay(stream,"g",("g/a",),True,SimpleNamespace(
                        color=color,output="dashboard",verbose=False,no_save=True,ping_server=False),console=c)
                    self.assertTrue(d.interactive)
                    self.assertFalse(d.dashboard)
                    self.assertEqual(c.no_color,color!="always")
        finally:
            os.close(master)
            os.close(slave)

    def test_actual_dumb_pty_ascii_cli(self):
        # Real CLI parser/catalog, actual PTY and production console selection.
        # Native network only is replaced by a synthetic probe result.
        program=r"""
import sys,os
from unittest.mock import patch
sys.path.insert(0,sys.argv[1])
import cli
sys.stdout.reconfigure(encoding='ascii',errors='strict')
sys.stderr.reconfigure(encoding='ascii',errors='strict')
with patch.object(cli,'run',return_value=0):
    sys.exit(cli.main(sys.argv[2:]))
"""
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            folder=root/"profiles/wireguard/g"
            folder.mkdir(parents=True)
            (folder/"a.conf").write_text(WG)
            env=dict(os.environ,TERM="dumb",VPN_ROUTE_PROFILE_DIR=str(root/"profiles"),
                     XDG_STATE_HOME=str(root/"state"),VPN_ROUTE_DEBUG_TIMING="0")
            for args in (["check","-N","-o","dashboard","g"],
                         ["list","-o","table"],["list","-o","plain"],["list","-o","tsv"]):
                with self.subTest(args=args):
                    master,slave=pty.openpty()
                    child=None
                    data=bytearray()
                    try:
                        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",40,240,0,0))
                        child=subprocess.Popen([sys.executable,"-c",program,str(Path(cli.__file__).parent),*args],
                                               env=env,stdin=slave,stdout=slave,stderr=slave,close_fds=True)
                        os.close(slave);slave=None
                        deadline=time.monotonic()+8
                        while time.monotonic()<deadline:
                            if select.select([master],[],[],.1)[0]:
                                try:
                                    chunk=os.read(master,65536)
                                except OSError as exc:
                                    if exc.errno==errno.EIO:
                                        break
                                    raise
                                if not chunk:
                                    break
                                data.extend(chunk)
                            elif child.poll() is not None:
                                break
                        self.assertEqual(child.wait(timeout=3),0,data[-3000:].decode("ascii"))
                        result=data.decode("ascii").replace("\r\n","\n")
                        self.assertNotIn("\x1b",result)
                        if args[-1]=="tsv":
                            self.assertEqual(result,"g/a\twireguard\n")
                        else:
                            self.assertTrue(all(line.startswith("  ") for line in result.splitlines() if line.strip()),result)
                            self.assertTrue(all(cell_len(line)<=160 for line in result.splitlines()))
                            self.assertTrue(any(not line.strip() for line in result.splitlines()))
                            if args[0]=="check":
                                self.assertIn("Dashboard unavailable",result)
                                self.assertIn("1 passed",result)
                            if args[-1]=="table":
                                self.assertIn("  "+"-"*156+"  ",result)
                    finally:
                        if child is not None and child.poll() is None:
                            child.kill();child.wait()
                        os.close(master)
                        if slave is not None:
                            os.close(slave)
