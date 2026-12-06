#!/usr/bin/env python3
"""Deterministic C04 terminal captures using the production Rich renderers."""
import io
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

class AsciiStream(io.StringIO):
    encoding = "ascii"


def capture(name, draw, width=120, height=30, *, color=True, ascii=False):
    stream = AsciiStream() if ascii else io.StringIO()
    console = Console(file=stream, width=width, height=height, record=True,
                      force_terminal=True, color_system="truecolor" if color else None, no_color=not color, markup=False,
                      highlight=False)
    draw(console, stream)
    (out / (name+".svg")).write_text(console.export_svg(title=name, clear=False))
    (out / (name+".txt")).write_text(console.export_text(clear=False))

targets = tuple(f"xeovo/node-{i:03d}" for i in range(420))
running = Snapshot(completed=144, passed=126, failed=18, active=targets[144],
                   active_since=152.2, recent_pass=tuple(f"node-{i:03d}" for i in range(134,144)),
                   recent_fail=tuple(f"node-{i:03d}" for i in range(10,20)), saved=144)

def dashboard(console, stream, snapshot, names=targets, name="xeovo", group=True, opts=options):
    d = CheckDisplay(stream, name, names, group, opts, console=console,
                     clock=lambda:154.0, hint="vpn-route list "+name)
    d.started=0
    d.snapshot=snapshot
    console.print(d.render())

for width,height in ((160,40),(120,30),(80,24),(60,20),(40,12),(30,8)):
    capture(f"running-{width}x{height}", lambda c,s:dashboard(c,s,running),width,height)
for width,height in ((40,12),(30,8)):
    capture(f"completed-{width}x{height}", lambda c,s:dashboard(c,s,Snapshot(completed=420,passed=402,failed=18,saved=420,final=True)),width,height)
    capture(f"interrupted-{width}x{height}",lambda c,s:dashboard(c,s,replace(running,active=None,interrupted=True,final=True)),width,height)
    capture(f"save-errors-{width}x{height}",lambda c,s:dashboard(c,s,replace(running,active=None,final=True,interrupted=True,saved=140,superseded=2,errors=2)),width,height)
capture("running-monochrome",lambda c,s:dashboard(c,s,running),color=False)
capture("running-ascii",lambda c,s:dashboard(c,s,running),color=False,ascii=True)
capture("running-icmp",lambda c,s:dashboard(c,s,running,opts=SimpleNamespace(**vars(options),ping_server=True)))
capture("single", lambda c,s:dashboard(c,s,Snapshot(active="germany-reality",active_since=152.2),
                                       ("germany-reality",),"germany-reality",False))
capture("completed",lambda c,s:dashboard(c,s,Snapshot(completed=420,passed=402,failed=18,saved=420,final=True)))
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
print(f"C04 captures: {out}")
