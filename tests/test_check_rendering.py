"""Deterministic C04 rendering contracts; no synthetic image substitutions."""
import io
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime, timezone

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from rich.console import Console
from rich.cells import cell_len
from check_display import CheckDisplay, Snapshot, COLORS, segments, profile_marker
from list_display import render


class AsciiStream(io.StringIO):
    encoding = "ascii"


class RenderTests(unittest.TestCase):
    def fixture(self,width=120,height=30,*,color=True,ascii=False,no_save=False,ping=False):
        stream=AsciiStream() if ascii else io.StringIO()
        console=Console(file=stream,width=width,height=height,force_terminal=True,
                        color_system="truecolor" if color else None,no_color=not color,
                        markup=False,highlight=False,record=True)
        opts=SimpleNamespace(color="always" if color else "never",output="plain",
                             verbose=False,no_save=no_save,ping_server=ping)
        names=tuple(f"g/nested/node-{i:04}" for i in range(420))
        display=CheckDisplay(stream,"g",names,True,opts,clock=lambda:154.0,
                             console=console,hint="vpn-route list g")
        display.started=0
        display.snapshot=Snapshot(completed=144,passed=126,failed=18,
                                  active=names[144],active_since=152.2,
                                  recent_pass=tuple(f"passed-{i:02}" for i in range(10)),
                                  recent_fail=tuple(f"failed-{i:02}" for i in range(10)),
                                  saved=144)
        return display,console

    def frame(self,d,c):
        c.print(d.render())
        result=c.export_text()
        lines=result.rstrip("\n").splitlines()
        self.assertLessEqual(len(lines),c.height,result)
        self.assertTrue(all(cell_len(line)<=c.width for line in lines),result)
        return result

    def test_wide_layout_and_preview_contract(self):
        d,c=self.fixture()
        result=self.frame(d,c)
        self.assertNotIn("VPN connectivity",result)
        self.assertIn("Checking g",result)
        self.assertNotIn("vpn-route · Checking",result)
        self.assertIn("02m 34s",result)
        self.assertIn("144 / 420 · 34.3%",result)
        self.assertIn("Checking · 1.8s",result)
        self.assertIn("nested/node-0144",result)
        self.assertIn("+265 more",result)
        self.assertIn("+116 more",result)
        self.assertIn("+8 more",result)
        for i in range(145,155):
            self.assertIn(f"nested/node-{i:04}",result)
        self.assertNotIn("nested/node-0155",result)
        for i in range(10):
            self.assertIn(f"passed-{i:02}",result)
            self.assertIn(f"failed-{i:02}",result)
        header=next(line for line in result.splitlines() if all(word in line for word in ("Checking","Passed","Failed","Waiting","Total")))
        self.assertEqual(sorted(("Checking","Passed","Failed","Waiting","Total"),key=header.index),
                         ["Checking","Passed","Failed","Waiting","Total"])

    def test_colors_do_not_color_profile_names_and_monochrome_segments(self):
        marker=profile_marker("PASS","profile",True)
        self.assertEqual(marker.plain,"✓ profile")
        self.assertEqual([(span.start,span.end,span.style) for span in marker.spans],[(0,1,COLORS["PASS"])])
        for unicode in (False,True):
            bar=segments((126,18,276),("PASS","FAIL","RULE"),100,unicode,monochrome=True)
            self.assertEqual(len(bar.plain),100)
            self.assertEqual([(s.start,s.end,s.style) for s in bar.spans],
                             [(0,30,COLORS["PASS"]),(30,34,COLORS["FAIL"]),(34,100,COLORS["RULE"])])
            self.assertEqual(len(set(bar.plain)),3)
        bar=segments((1,1,1,1),("PASS","FAIL","UNCHECKED","STALE"),20,False,monochrome=True)
        self.assertEqual(bar.plain,"+++++xxxxx.....~~~~~")

    def test_all_sizes_and_final_states(self):
        for width,height in ((160,40),(120,30),(80,24),(60,20),(40,12),(30,8)):
            for mode in ("running","completed","interrupted","no-save","errors","superseded"):
                with self.subTest(width=width,height=height,mode=mode):
                    d,c=self.fixture(width,height,no_save=mode=="no-save",ping=True)
                    if mode in ("completed","no-save","errors","superseded"):
                        d.snapshot=Snapshot(completed=420,passed=402,failed=18,final=True,
                                            saved=0 if mode=="no-save" else 418 if mode in ("errors","superseded") else 420,
                                            errors=2 if mode=="errors" else 0,superseded=2 if mode=="superseded" else 0)
                    elif mode=="interrupted":
                        d.snapshot=replace(d.snapshot,active=None,final=True,interrupted=True)
                    result=self.frame(d,c)
                    if mode=="interrupted":
                        self.assertIn("Check interrupted",result)
                        self.assertIn("276",result)
                    if mode=="no-save":
                        self.assertIn("Results not saved",result)
                    if mode=="errors":
                        self.assertIn("2",result)
                        self.assertIn("error",result.lower())
                    if mode=="superseded":
                        self.assertIn("superseded",result.lower())
                    if width>=30:
                        self.assertIn("ICMP",result)
                        self.assertNotIn("ICMP endpoint reachability",result)
                    if mode=="completed":
                        self.assertIn("402",result)
                        self.assertIn("18",result)

    def test_ascii_fallback_and_empty_preview(self):
        d,c=self.fixture(color=False,ascii=True)
        result=self.frame(d,c)
        result.encode("ascii")
        self.assertIn("+",result)
        self.assertIn("x",result)
        self.assertIn("-",result)
        d,c=self.fixture()
        d.targets=("g/only",)
        d.total=1
        d.snapshot=Snapshot(active="g/only",active_since=152.0)
        result=self.frame(d,c)
        self.assertIn("Waiting (0)",result)
        self.assertIn("Passed (0)",result)
        self.assertIn("Failed (0)",result)
        self.assertIn("—",result)
