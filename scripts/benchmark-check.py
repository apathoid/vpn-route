#!/usr/bin/env python3
"""Comparable rootless workloads, real catalog/subscription state, no VPN."""
import contextlib
import io
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

source=Path(sys.argv[1]).resolve()
sys.path.insert(0,str(source/"src"))
import cli
candidate=(source/"src"/"check_state.py").exists()
REPEATS=3


class TTYString(io.StringIO):
    def isatty(self):
        return True


def measure(fn, repeats=REPEATS, *, interactive=False):
    values=[]
    for _ in range(repeats):
        start=time.perf_counter()
        with contextlib.redirect_stdout(TTYString() if interactive else io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            result=fn()
        if isinstance(result,int) and result:
            raise RuntimeError(f"Unexpected exit {result}")
        values.append((time.perf_counter()-start)*1000)
    return round(statistics.median(values),3)


def fake_run(argv, *, entries, diagnostic):
    kind,profile=entries[argv[1]]
    snapshot=cli.capture_profile(kind,profile,entries)
    if candidate:
        diagnostic["digest"]=cli.profile_digest(snapshot)
    return 0


def populate(root, manual, managed, composite):
    folder=root/"profiles"/"wireguard"/"g"
    folder.mkdir(parents=True)
    for i in range(manual):
        (folder/f"wg-{i:04}.conf").write_text("[Peer]\nEndpoint = example.invalid:51820\n")
    if managed:
        sub=cli.subscription_module()
        feed="".join(f"trojan://benchmark-secret-value@host-{i:04}.example.invalid:443?security=tls#proxy-{i:04}\n"
                     for i in range(managed)).encode()
        with patch.object(sub,"fetch",return_value=feed),patch.object(sub,"validate_profiles"):
            sub.synchronize(sub.SubscriptionStore(root/"profiles"),"g",lambda:set(cli.manual_profiles()),
                            cli.proxy_contract_module(),add=True,url="https://example.invalid/feed")
    if composite:
        routes=root/"profiles"/"routes"/"g"
        routes.mkdir(parents=True)
        catalog=cli.profiles()
        left=[name for name,(kind,_) in catalog.items() if kind=="wireguard"]
        right=[name for name,(kind,_) in catalog.items() if kind=="proxy"]
        for i in range(composite):
            (routes/f"route-{i:04}.json").write_text(json.dumps({
                "version":1,"connections":{"work":left[i%len(left)],"personal":right[(i//2)%len(right)]}}))


def dashboard_frame(count, width=120, height=30, *, final=False):
    from rich.console import Console
    from check_display import CheckDisplay, Snapshot
    stream=io.StringIO()
    console=Console(file=stream,width=width,height=height,force_terminal=True,color_system="truecolor")
    opts=SimpleNamespace(color="always",output="plain",verbose=False,no_save=False,ping_server=False)
    names=tuple(f"g/node-{i:04}" for i in range(count))
    d=CheckDisplay(stream,"g",names,True,opts,console=console,clock=lambda:154.0)
    d.snapshot=Snapshot(completed=144,passed=126,failed=18,active=names[144],
                        active_since=152.2,recent_pass=names[134:144],recent_fail=names[10:20],saved=144)
    if final:
        # Valid bounded final snapshot, independent of the total catalog size.
        from dataclasses import replace
        passed=count-64
        d.snapshot=replace(d.snapshot,completed=count,passed=passed,failed=64,active=None,final=True,
                           saved=count,recent_pass=names[-20:-10],recent_fail=names[-10:])
    # Construct display only once; measure refresh, not initial catalog copy.
    def draw():
        console.print(d.render())
        stream.seek(0)
        stream.truncate()
    draw()
    return measure(draw, repeats=30)


workloads=[("manual",n,0,0) for n in (1,10,100,420,1200)]
workloads += [("managed",0,n,0) for n in (100,420,1200)]
workloads += [("mixed",n//2,n//2,0) for n in (420,1200)]
workloads += [("composite",30,30,60)]
results=[]
for name,manual,managed,composite in workloads:
    n=manual+managed+composite
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        with patch.dict(os.environ,{"VPN_ROUTE_PROFILE_DIR":str(root/"profiles"),
                                    "XDG_STATE_HOME":str(root/"state"),"VPN_ROUTE_DEBUG_TIMING":"0"}):
            populate(root,manual,managed,composite)
            if len(cli.profiles())!=n:
                raise RuntimeError("Incorrect benchmark catalog size")
            row={"workload":name,"profiles":n,"discovery_ms":measure(cli.profiles),
                 "list_tsv_ms":measure(lambda:cli.main(["list"]))}
            with patch.object(cli,"run",side_effect=fake_run):
                if candidate:
                    row["check_no_save_ms"]=measure(lambda:cli.main(["check","--no-save","g"]))
                row["check_ms"]=measure(lambda:cli.main(["check","g"]))
            if candidate:
                for key,args in (("list_table_ms",["--output","table"]),
                                 ("list_plain_ms",["--output","plain"]),
                                 ("list_filtered_ms",["--passed","--output","tsv"]),
                                 ("list_summary_ms",["--summary"]),
                                 ("list_verbose_ms",["--verbose"])):
                    row[key]=measure(lambda:cli.main(["list",*args]))
                with patch.dict(os.environ,{"TERM":"xterm-256color","COLUMNS":"120","LINES":"30","NO_COLOR":"1"}):
                    row["list_interactive_table_ms"]=measure(lambda:cli.main(["list","--output","table"]),interactive=True)
                    row["list_interactive_summary_ms"]=measure(lambda:cli.main(["list","--summary","--output","table"]),interactive=True)
            results.append(row)
frames={str(n):dashboard_frame(n) for n in (420,1200)} if candidate else {}
wide={f"{n}-{w}x{h}":dashboard_frame(n,w,h) for n in (420,1200)
      for w,h in ((240,50),(320,60))} if candidate else {}
finals={f"{n}-{w}x{h}":dashboard_frame(n,w,h,final=True) for n in (420,1200)
        for w,h in ((120,30),(240,50),(320,60))} if candidate else {}
print(json.dumps({"candidate":candidate,"repeats":REPEATS,"milliseconds":results,
                  "dashboard_frame_ms_median_30":frames,"wide_frame_ms_median_30":wide,
                  "completed_frame_ms_median_30":finals},indent=2))
