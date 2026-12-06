#!/usr/bin/env python3
"""Deterministic C04 terminal captures using the production Rich renderers."""
import io
import contextlib
import json
import os
import tempfile
from unittest.mock import patch
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from dataclasses import replace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from rich.console import Console
from check_display import CheckDisplay, Snapshot
from list_display import render

out = Path(sys.argv[1] if len(sys.argv)>1 else "c04-artifacts")
out.mkdir(parents=True, exist_ok=True)
options = SimpleNamespace(color="always", output="plain", verbose=False, no_save=False)
now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)

class CaptureTTY(io.StringIO):
    def isatty(self):
        return True


class AsciiTTY(io.TextIOWrapper):
    def isatty(self):
        return True


def capture(name, draw, width=120, height=30, *, color=True, ascii=False, dumb=False):
    stream = AsciiTTY(io.BytesIO(),encoding="ascii",errors="strict") if ascii else CaptureTTY()
    console = Console(file=stream, width=width, height=height, record=True,
                      force_terminal=not dumb, color_system="truecolor" if color else None, no_color=not color, markup=False,
                      highlight=False)
    draw(console, stream)
    (out / (name+".svg")).write_text(console.export_svg(title=name, clear=False))
    (out / (name+".txt")).write_text(console.export_text(clear=False))
    if ascii:
        stream.flush()
        stream.buffer.getvalue().decode("ascii")
        stream.close()

last_pass=("spain-01","spain-02","sweden-01","sweden-02","sweden-03",
           "switzerland-01","uk-01","uk-02","uk-03","uk-04")
last_fail=("norway-04","poland-04","portugal-02","spain-04","sweden-04",
           "sweden-05","switzerland-03","uk-05","uk-06","uk-07")
targets = tuple(sorted([f"xeovo/node-{i:03d}" for i in range(400)]
                       + ["xeovo/"+name for name in (*last_pass,*last_fail)]))
running = Snapshot(completed=144, passed=126, failed=18, active=targets[144],
                   active_since=152.2, recent_pass=tuple(f"node-{i:03d}" for i in range(134,144)),
                   recent_fail=tuple(f"node-{i:03d}" for i in range(10,20)), saved=144)

def dashboard(console, stream, snapshot, names=targets, name="xeovo", group=True, opts=options):
    d = CheckDisplay(stream, name, names, group, opts, console=console,
                     clock=lambda:522.0 if snapshot.final else 154.0, hint="vpn-route list "+("-pP " if getattr(opts,"ping_server",False) else "-P ")+name)
    d.started=0
    d.snapshot=snapshot
    console.print(d.render())

completed = Snapshot(completed=420,passed=356,failed=64,saved=420,final=True,ended_at=522.0,
                     recent_pass=last_pass,recent_fail=last_fail)
interrupted=replace(running,active=None,interrupted=True,final=True,ended_at=154.0)
for width,height in ((160,40),(120,30),(80,24),(60,20),(40,12),(30,8),(200,40),(240,50),(320,60)):
    capture(f"running-{width}x{height}", lambda c,s:dashboard(c,s,running),width,height)
for width,height in ((40,12),(30,8)):
    capture(f"completed-{width}x{height}", lambda c,s:dashboard(c,s,completed),width,height)
    capture(f"interrupted-{width}x{height}",lambda c,s:dashboard(c,s,replace(running,active=None,interrupted=True,final=True)),width,height)
    capture(f"save-errors-{width}x{height}",lambda c,s:dashboard(c,s,replace(running,active=None,final=True,interrupted=True,saved=140,superseded=2,errors=2)),width,height)
capture("running-monochrome",lambda c,s:dashboard(c,s,running),color=False)
capture("running-ascii",lambda c,s:dashboard(c,s,running),color=False,ascii=True)
capture("running-icmp",lambda c,s:dashboard(c,s,running,opts=SimpleNamespace(**vars(options),ping_server=True)))
capture("single", lambda c,s:dashboard(c,s,Snapshot(active="germany-reality",active_since=152.2),
                                       ("germany-reality",),"germany-reality",False))
capture("completed",lambda c,s:dashboard(c,s,completed))
capture("interrupted",lambda c,s:dashboard(c,s,replace(running,active=None,interrupted=True,final=True)))
capture("no-save",lambda c,s:dashboard(c,s,replace(running,saved=0),opts=SimpleNamespace(**{**vars(options),"no_save":True})))
capture("save-errors",lambda c,s:dashboard(c,s,replace(running,saved=140,superseded=2,errors=2)))

def plain(c,s):
    d=CheckDisplay(s,"xeovo",targets[:8],True,options,clock=lambda:154.0,console=c)
    d.started=145
    with d:
        for i,n in enumerate(targets[:8]):
            d.finish(n,1 if i==3 else 0,0.12+i*0.13,saved=True)
        d.end()
capture("plain",plain)

rows=[]
for name,kind,status,seconds in [
    ("home","WireGuard","PASS",120),("office","AmneziaWG","FAIL",700),
    ("xeovo/finland","VLESS","PASS",180),("xeovo/germany","VLESS","PASS",240),
    ("xeovo/netherlands","Trojan","FAIL",900),("xeovo/sweden","VLESS","STALE",1000),
    ("xeovo/uk","Shadowsocks","UNCHECKED",0),("xeovo/europe/france","VLESS","PASS",330),
    ("xeovo/europe/italy","VMess","UNCHECKED",0)]:
    result=None if status=="UNCHECKED" else {
        "completed_at":(now-timedelta(seconds=seconds)).isoformat(),
        "duration_ms":230,"exit_code":1 if status=="FAIL" else 0,
        "timeout_seconds":10,"mode":"isolated","custom_url":False,
        "reason":None,"outcome":"FAIL" if status=="FAIL" else "PASS"}
    rows.append(dict(name=name,type=kind,status=status,result=result,stale_reason="Configuration changed" if status=="STALE" else None))
for summary,verbose,label in ((False,False,"list"),(True,False,"summary"),(False,True,"list-verbose")):
    opts=SimpleNamespace(color="always",summary=summary,verbose=verbose,ping_server=False)
    capture(label,lambda c,s:render(rows,opts,s,now=now,console=c))
for summary,verbose,label in ((False,False,"list-plain"),(True,False,"summary-plain"),(False,True,"list-plain-verbose")):
    opts=SimpleNamespace(color="never",summary=summary,verbose=verbose,ping_server=False)
    capture(label,lambda c,s:render(rows,opts,s,now=now,console=c,output="plain"),color=False)
icmp_rows=[dict(row,result=dict(row["result"],mode=None,custom_url=None) if row["result"] else None)
           for row in rows]
opts=SimpleNamespace(color="never",summary=False,verbose=True,ping_server=True)
capture("list-icmp-verbose",lambda c,s:render(icmp_rows,opts,s,now=now,console=c,output="plain"),color=False)

long_group="provider/europe/northern-region/long-parent/region"
long_targets=tuple(long_group+f"/europe/northern-region/long-parent/server-{i:04}" for i in range(420))
long_running=replace(running,active=long_targets[144],
                     recent_pass=tuple(n[len(long_group)+1:] for n in long_targets[134:144]),
                     recent_fail=tuple(n[len(long_group)+1:] for n in long_targets[10:20]))
for label,width,height in (("dashboard-ascii-long-name",80,24),("dashboard-ascii-compact",30,8)):
    capture(label,lambda c,s:dashboard(c,s,long_running,long_targets,long_group),width,height,color=False,ascii=True)

def tiny_final(c,s):
    d=CheckDisplay(s,long_group,long_targets,True,options,clock=lambda:154.0,console=c)
    d.snapshot=Snapshot(completed=420,passed=402,failed=18,saved=416,errors=2,superseded=2,final=True)
    # The same durable fallback used after Live exits on tiny terminals.
    if d.final_needs_plain():
        c.print()
        d.print_summary(explicit_title=True)
    else:
        c.print(d.render())
capture("dashboard-final-small-save-errors",tiny_final,24,4,color=False,ascii=True)

nested_rows=[dict(row,name="provider/europe/northern-region/long-parent/"+group+"/"+row["name"].rpartition("/")[2])
             for group,row in zip(("finland","sweden"),rows[:2])]
for summary,label in ((False,"list-nested-long-groups"),(True,"summary-nested-long-groups")):
    opts=SimpleNamespace(color="always",summary=summary,verbose=False,ping_server=False)
    capture(label,lambda c,s:render(nested_rows,opts,s,now=now,console=c),40,24)

def verbose_check(c,s):
    # Execute the production CLI and check_profile, not just CheckDisplay
    # with a verbose option. Stub only the native tunnel/application boundary.
    import cli
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        folder=root/"profiles"/"wireguard"/"fixture"
        folder.mkdir(parents=True)
        (folder/"finland.conf").write_text("[Peer]\nEndpoint = example.invalid:51820\n")
        (folder/"sweden.conf").write_text("[Peer]\nEndpoint = example.invalid:51820\n")
        @contextlib.contextmanager
        def tunnel(name,kind,snapshot,owner,**kwargs):
            yield {"namespace":"fixture","kind":kind}
        def application(namespace,argv,**kwargs):
            # Synthetic native curl status, same --write-out format.
            print("vpn-route: HTTP 200, elapsed 0.024s, remote 192.0.2.1")
            return 0
        def console_factory(*args,**kwargs):
            return c
        with patch.dict(os.environ,{"VPN_ROUTE_PROFILE_DIR":str(root/"profiles"),
                        "XDG_STATE_HOME":str(root/"state"),"VPN_ROUTE_DEBUG_TIMING":"0"}), \
             patch.object(cli,"tunnel_session",side_effect=tunnel), \
             patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
             patch.object(cli,"run_user_application",side_effect=application), \
             patch("check_display.console_for",side_effect=console_factory):
            # Direct native diagnostics and Rich output share a real captured
            # stream; record native lines via a small fixture-only text sink.
            class Sink:
                encoding = "utf-8"
                def isatty(self):
                    return False
                def write(self,value):
                    from rich.text import Text
                    if value and value!="\n":
                        c.print(Text(value.rstrip("\n")),soft_wrap=True)
                    return len(value)
                def flush(self):
                    pass
            with contextlib.redirect_stdout(Sink()),contextlib.redirect_stderr(Sink()):
                if cli.main(["check","--verbose","fixture"])!=0:
                    raise RuntimeError("verbose fixture failed")

capture("check-verbose",verbose_check)
# Required C04R.3 visual evidence; use the actual shared render paths.
capture("dashboard-running-120x30",lambda c,s:dashboard(c,s,running))
capture("dashboard-completed-120x30",lambda c,s:dashboard(c,s,completed))
capture("dashboard-interrupted-120x30",lambda c,s:dashboard(c,s,interrupted))
capture("dashboard-completed-no-save",lambda c,s:dashboard(c,s,replace(completed,saved=0),
        opts=SimpleNamespace(**{**vars(options),"no_save":True})))
def completed_save_errors(c,s):
    d=CheckDisplay(s,"xeovo",targets,True,options,console=c,clock=lambda:522.0)
    d.started=0
    d.snapshot=replace(completed,saved=418,errors=2)
    d.warn("Result save failed; commit outcome may be unconfirmed")
    c.print(d.render())
capture("dashboard-completed-save-errors",completed_save_errors)
capture("dashboard-completed-superseded",lambda c,s:dashboard(c,s,replace(completed,saved=418,superseded=2)))
capture("dashboard-completed-compact",lambda c,s:dashboard(c,s,completed),60,20)
capture("dashboard-wide-240x50",lambda c,s:dashboard(c,s,running),240,50)
capture("dashboard-completed-wide-320x60",lambda c,s:dashboard(c,s,completed),320,60)
capture("dashboard-ascii",lambda c,s:dashboard(c,s,completed),80,24,color=False,ascii=True)
capture("dashboard-monochrome",lambda c,s:dashboard(c,s,completed),color=False)
capture("dashboard-icmp",lambda c,s:dashboard(c,s,completed,
        opts=SimpleNamespace(**vars(options),ping_server=True)))
for summary,ping,verbose,label,w,h in (
        (False,False,False,"list-grouped",120,30),(False,False,False,"list-wide-240x50",240,50),
        (True,False,False,"list-summary",120,30),(False,True,False,"list-icmp",120,30)):
    opts=SimpleNamespace(color="always",summary=summary,verbose=verbose,ping_server=ping)
    capture(label,lambda c,s:render(icmp_rows if ping else rows,opts,s,now=now,console=c),w,h)
# R4: actual production render paths with dumb-terminal TTY streams, not Live.
def dumb_list(c,s):
    with patch.dict(os.environ,{"TERM":"dumb"}):
        opts=SimpleNamespace(color="never",summary=False,verbose=False,ping_server=False)
        render(rows,opts,s,now=now,console=c)
capture("list-dumb-terminal",dumb_list,240,50,color=False,ascii=True,dumb=True)

def dumb_check(c,s):
    with patch.dict(os.environ,{"TERM":"dumb"}):
        opts=SimpleNamespace(**{**vars(options),"output":"dashboard","color":"never"})
        d=CheckDisplay(s,"xeovo",targets[:3],True,opts,console=c,clock=lambda:154.0)
        d.started=145
        with d:
            for index,name in enumerate(targets[:3]):
                d.begin(name)
                d.finish(name,22 if index==1 else 0,.25,saved=True)
            d.end()
capture("check-dumb-terminal",dumb_check,240,50,color=False,ascii=True,dumb=True)

long_completed=replace(completed,
    recent_pass=tuple(n[len(long_group)+1:] for n in long_targets[400:410]),
    recent_fail=tuple(n[len(long_group)+1:] for n in long_targets[410:420]))
capture("dashboard-completed-long-name",
        lambda c,s:dashboard(c,s,long_completed,long_targets,long_group),80,24)
print(f"C04 captures: {out}")
