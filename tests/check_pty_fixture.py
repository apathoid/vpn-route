"""Rootless PTY fixture: real CLI, diagnostic child and Live; fake VPN only."""
import contextlib
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import cli

root=Path(os.environ["C04_FIXTURE_ROOT"])
original=subprocess.Popen
counter=0


@contextlib.contextmanager
def tunnel(name, kind, captured, owner, **kwargs):
    try:
        yield {"namespace":"fixture"}
    finally:
        with (root/"cleanup").open("a") as out:
            out.write(name+"\n")


def spawn(argv, **kwargs):
    global counter
    if argv[0] != "/run/wrappers/bin/sudo":
        return original(argv, **kwargs)
    counter += 1
    if counter == 1:
        code = "import os; os.write(1,b'SYNTHETIC-PRIVATE-OUTPUT'*40000); os.write(2,b'SYNTHETIC-PRIVATE-ERROR'*40000)"
    else:
        code = "import pathlib,time; pathlib.Path("+repr(str(root/"active"))+").touch(); time.sleep(30)"
    return original([sys.executable,"-c",code], **kwargs)


with patch.object(cli,"tunnel_session",side_effect=tunnel), \
     patch.object(cli,"isolated_registration",return_value=contextlib.nullcontext()), \
     patch.object(cli,"session_alive",return_value=True), \
     patch.object(cli.subprocess,"Popen",side_effect=spawn):
    selection = (["--target", "g/a", "--target", "g/b", "--target", "g/c"]
                 if os.environ.get("C05_EXPLICIT_TARGETS") == "1" else ["g"])
    sys.exit(cli.main(["check", "--output", "dashboard", *selection]))
