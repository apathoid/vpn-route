#!/usr/bin/env python3
"""Compare catalog/presentation/storage overhead without network or privileges."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

source=Path(sys.argv[1]).resolve()
sys.path.insert(0,str(source/"src"))
import cli
candidate=(source/"src"/"check_state.py").exists()

def measure(fn):
    start=time.perf_counter()
    with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
        result=fn()
    if isinstance(result,int) and result:
        raise RuntimeError(f"Unexpected exit {result}")
    return round((time.perf_counter()-start)*1000,3)

def fake_run(argv, *, entries, diagnostic):
    kind,profile=entries[argv[1]]
    snapshot=cli.capture_profile(kind,profile,entries)
    if candidate:
        diagnostic["digest"]=cli.profile_digest(snapshot)
    return 0

results=[]
for n in (1,10,100,420,1200):
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        folder=root/"profiles"/"wireguard"/"g"
        folder.mkdir(parents=True)
        for i in range(n):
            (folder/f"node-{i:04}.conf").write_text("[Peer]\nEndpoint = example.invalid:51820\n")
        with patch.dict(os.environ,{"VPN_ROUTE_PROFILE_DIR":str(root/"profiles"),
                                    "XDG_STATE_HOME":str(root/"state"),"VPN_ROUTE_DEBUG_TIMING":"0"}):
            row={"profiles":n,"discovery_ms":measure(cli.profiles),
                 "list_tsv_ms":measure(lambda:cli.main(["list"]))}
            with patch.object(cli,"run",side_effect=fake_run):
                if candidate:
                    row["check_no_save_ms"]=measure(lambda:cli.main(["check","--no-save","g"]))
                row["check_ms"]=measure(lambda:cli.main(["check","g"]))
            if candidate:
                for key,args in (("list_table_ms",["--output","table"]),
                                 ("list_filtered_ms",["--passed"]),
                                 ("list_summary_ms",["--summary"])):
                    row[key]=measure(lambda:cli.main(["list",*args]))
            results.append(row)
print(json.dumps({"candidate":candidate,"milliseconds":results},indent=2))
