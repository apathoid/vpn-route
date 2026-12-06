"""Rich presentation of sequential checks, without execution or persistence."""
from collections import deque
from dataclasses import dataclass
import os
import time

from rich.console import Console, Group
from rich.live import Live
from rich.padding import Padding
from rich.constrain import Constrain
from rich.table import Table
from rich.text import Text

COLORS = {"PASS": "#55b875", "FAIL": "#df6262", "CHECKING": "#e6c45a",
          "WAITING": "#65b9df", "UNCHECKED": "#9ca3af", "STALE": "#d5a333",
          "RULE": "#363b42", "UNAVAILABLE": "#9ca3af"}
SYMBOLS = {"PASS": ("✓", "+"), "FAIL": ("×", "x"), "CHECKING": ("◌", ">"),
           "WAITING": ("·", "."), "UNCHECKED": ("○", "o"), "STALE": ("~", "~")}


def is_tty(stream):
    return bool(getattr(stream, "isatty", lambda: False)())


def terminal(stream):
    return is_tty(stream) and os.environ.get("TERM") != "dumb"


def unicode_ok(stream):
    try:
        "✓×◌Ⅱ▶━─═░▒…└—".encode(getattr(stream, "encoding", None) or "utf-8")
        return True
    except (UnicodeError, LookupError):
        return False


def console_for(stream, color, **kwargs):
    enabled = color == "always" or (color == "auto" and terminal(stream)
                                     and not os.environ.get("NO_COLOR")
                                     and os.environ.get("CLICOLOR") != "0")
    # Rich may assume 80x25 for TERM=dumb when colors are explicitly forced.
    # There is no Live in that mode; use the actual TTY dimensions if available.
    if is_tty(stream) and os.environ.get("TERM") == "dumb":
        try:
            size = os.get_terminal_size(stream.fileno())
        except (AttributeError, ValueError, OSError):
            pass
        else:
            if size.columns:
                kwargs.setdefault("width", size.columns)
            if size.lines:
                kwargs.setdefault("height", size.lines)
    return Console(file=stream, force_terminal=terminal(stream) or enabled, no_color=not enabled,
                   color_system=("standard" if os.environ.get("TERM")=="dumb" else "auto") if enabled else None, markup=False,
                   highlight=False, **kwargs)


def mark(status, unicode):
    return SYMBOLS[status][0 if unicode else 1]


def styled(value, status):
    return Text(str(value), style=COLORS[status])


MAX_DISPLAY_WIDTH = 160


def display_geometry(console):
    width, height = console.size
    outer = max(1, min(width, MAX_DISPLAY_WIDTH))
    padding = 2 if outer >= 60 else 1 if outer >= 36 else 0
    return outer, padding, max(1,outer-2*padding), max(1,height-1)


def container(console, renderable, *, top=0, geometry=None):
    outer, padding, _, _ = display_geometry(console) if geometry is None else geometry
    return Constrain(Padding(renderable,(top,padding,0,padding)), width=outer)


def human_print(console, renderable=None, *, interactive=False):
    if renderable is None:
        console.print()
    elif interactive:
        console.print(container(console,renderable))
    else:
        console.print(renderable, soft_wrap=True)


def check_type_label(options):
    return "ICMP" if getattr(options, "ping_server", False) else ""


def compact_counters(fields, total):
    table=Table.grid(expand=False,padding=(0,2))
    digits=len(str(total))
    for label,_,_ in fields:
        table.add_column(width=max(len(label),digits),justify="left",overflow="fold")
    table.add_row(*(styled(label,status) for label,_,status in fields))
    table.add_row(*(styled(value,status) for _,value,status in fields))
    return table


def profile_marker(status, name, unicode):
    label = Text()
    label.append(mark(status, unicode), COLORS[status])
    label.append(" " + name)
    return label


def preview_name(name, width, unicode):
    """Abbreviate ASCII logical profile names, favoring their final component.

    Only bounded dashboard previews call this helper; actual names and
    machine-readable output retain their full identity.
    """
    if len(name) <= width:
        return name
    if width <= 0:
        return ""
    marker = "…" if unicode else "..."
    if width <= len(marker):
        return name[-width:]
    available = width-len(marker)
    _, sep, tail = name.rpartition("/")
    if sep and len(tail)+1 < available:
        suffix = "/"+tail
        budget = available-len(suffix)
        first = name.partition("/")[0]+"/"
        prefix = first if len(first)<=budget else name[:budget]
        return prefix+marker+suffix
    if sep and len(tail)<=available:
        return marker+tail
    # If even the final component is too long, favor its distinguishing end.
    tail_width=max(1,available*2//3)
    return name[:available-tail_width]+marker+name[-tail_width:]


def duration(seconds):
    return f"{int(seconds)//60:02d}m {int(seconds)%60:02d}s"


def overflow_mode(unicode):
    # Rich's ellipsis is always U+2026, even with an ASCII Console.
    return "ellipsis" if unicode else "crop"


def truncate(text, width, unicode):
    if unicode:
        text.truncate(width, overflow="ellipsis")
    elif text.cell_len > width:
        marker = "." * min(3, width)
        text.truncate(max(0, width-len(marker)), overflow="crop")
        text.append(marker)
    return text


def safe_message(value, stream):
    encoding = getattr(stream, "encoding", None) or "utf-8"
    return value.encode(encoding, errors="backslashreplace").decode(encoding)


def pair(left, right, *, unicode=True):
    table = Table.grid(expand=True)
    table.add_column(ratio=1, overflow=overflow_mode(unicode), no_wrap=True)
    table.add_column(justify="right", overflow=overflow_mode(unicode), no_wrap=True)
    table.add_row(left, right)
    return table


def rule(width, unicode):
    return styled(("─" if unicode else "-") * max(1, width), "RULE")


def segments(counts, statuses, width, unicode, *, monochrome=False):
    total = sum(counts)
    result = Text()
    used = running = 0
    for count, status in zip(counts, statuses):
        running += count
        boundary = round(running * width / total) if total else 0
        if monochrome or not unicode:
            symbols = ({"PASS":"━","FAIL":"═","RULE":"─","UNCHECKED":"░","STALE":"▒"}
                       if unicode else {"PASS":"+","FAIL":"x","RULE":"-","UNCHECKED":".","STALE":"~"})
            char = symbols[status]
        else:
            char = "━"
        result.append(char * (boundary-used), COLORS[status])
        used = boundary
    return result


@dataclass(frozen=True)
class Snapshot:
    completed: int = 0
    passed: int = 0
    failed: int = 0
    active: str | None = None
    active_since: float = 0.0
    recent_pass: tuple = ()
    recent_fail: tuple = ()
    saved: int = 0
    superseded: int = 0
    errors: int = 0
    interrupted: bool = False
    final: bool = False
    ended_at: float | None = None


class CheckDisplay:
    """One bounded immutable render snapshot per main-thread update."""
    def __init__(self, stream, name, targets, group, options, *, clock=time.monotonic,
                 console=None, hint=None):
        self.stream, self.name, self.targets, self.group = stream, name, tuple(targets), group
        self.options, self.clock, self.hint = options, clock, hint
        self.total = len(targets)
        self.name_width = min(40, max((len(self.display_name(n)) for n in self.targets), default=0))
        self.started = clock()
        self.unicode = unicode_ok(stream)
        self.dot = " · " if self.unicode else " | "
        self.overflow = overflow_mode(self.unicode)
        self.console = console or console_for(stream, options.color)
        self.snapshot = Snapshot()
        self.type_label = check_type_label(options)
        self.monochrome = self.console.no_color or self.console.color_system is None
        self.unknown_failure = False
        self.passes, self.failures = deque(maxlen=10), deque(maxlen=10)
        self.dashboard = (options.output != "plain" and terminal(stream)
                          and not options.verbose and os.environ.get("VPN_ROUTE_DEBUG_TIMING") != "1")
        self.live = None
        self.interactive = is_tty(stream)

    def emit(self, renderable):
        human_print(self.console,renderable,interactive=self.interactive)

    def display_name(self, name):
        return name[len(self.name)+1:] if self.group and name.startswith(self.name+"/") else name

    def __enter__(self):
        if self.interactive and not self.dashboard:
            self.console.print()
        if self.options.output == "dashboard" and not self.dashboard:
            self.warn("Dashboard unavailable; using plain output (terminal or verbose/timing mode).")
        if self.dashboard:
            self.live = Live(console=self.console, get_renderable=self.render,
                             refresh_per_second=4, screen=False, transient=False,
                             redirect_stdout=False, redirect_stderr=False,
                             vertical_overflow="crop")
            try:
                self.live.start(refresh=True)
            except BaseException:
                self.live.stop()
                raise
        else:
            suffix = self.dot + self.type_label if self.type_label else ""
            self.emit(Text(f"Checking {self.name}{self.dot}{self.total} "
                           + ("profile" if self.total == 1 else "profiles") + suffix))
        return self

    def __exit__(self, typ, value, traceback):
        if self.live is not None:
            # A small terminal must not hide a finalized outcome or a save
            # failure. Finish Live, restore the cursor, and print durable text.
            fallback = self.snapshot.final and self.final_needs_plain()
            if fallback:
                self.live.transient = True
            self.live.stop()
            self.live = None
            if fallback:
                self.console.print()
                self.print_summary(explicit_title=True)

    def warn(self, message):
        # Our warning text, not native child output, shares the human geometry.
        self.emit(Text("vpn-route: " + safe_message(message, self.stream), overflow="fold"))

    def begin(self, name):
        from dataclasses import replace
        self.snapshot = replace(self.snapshot, active=name, active_since=self.clock())

    def finish(self, name, code, elapsed, *, saved=False, superseded=False, error=False, reason=None):
        s = self.snapshot
        status = "PASS" if code == 0 else "FAIL"
        (self.passes if code == 0 else self.failures).append(self.display_name(name))
        self.snapshot = Snapshot(s.completed+1, s.passed+int(code == 0),
                                 s.failed+int(code != 0), None, 0,
                                 tuple(self.passes), tuple(self.failures),
                                 s.saved+int(saved), s.superseded+int(superseded),
                                 s.errors+int(error))
        if code and not reason:
            self.unknown_failure = True
        if not self.dashboard:
            size = max(2, len(str(self.total)))
            line = Text(f"[{s.completed+1:0{size}d}/{self.total:0{size}d}] ")
            line.append(f"{mark(status,self.unicode)} {status}", COLORS[status])
            line.append(f" {self.display_name(name):<{self.name_width}}  {elapsed:.2f}s")
            if code and not reason:
                line.append(self.dot + f"exit {code}")
            elif code and self.options.verbose:
                line.append(f" (exit {code})")
            if reason:
                line.append(self.dot + reason)
            self.emit(line)

    def saved_text(self, s, *, final_label=True):
        if self.options.no_save:
            return "Results not saved"
        if final_label and s.final and s.completed == s.saved and not s.interrupted and not (s.errors or s.superseded):
            return f"All {s.saved} results saved"
        parts = [f"{s.saved} results saved"]
        if s.superseded:
            parts.append(f"{s.superseded} superseded")
        if s.errors:
            parts.append(f"{s.errors} save errors")
        return self.dot.join(parts)

    def saved_label(self, s):
        label = Text()
        if s.saved and not s.errors and not s.superseded:
            label.append(mark("PASS", self.unicode)+" ", COLORS["PASS"])
        label.append(self.saved_text(s))
        return label

    def end(self, interrupted=False):
        from dataclasses import replace
        self.snapshot = replace(self.snapshot, active=None, final=True, interrupted=interrupted, ended_at=self.clock())
        if self.live is None:
            self.print_summary()

    def print_summary(self, *, explicit_title=False):
        s = self.snapshot
        parts = [f"{s.passed} passed", f"{s.failed} failed",
                 f"{s.completed}/{self.total} checked", f"{self.elapsed(s):.2f}s",
                 self.saved_text(s, final_label=False)]
        if s.interrupted or explicit_title:
            parts.insert(0, "Check interrupted" if s.interrupted else "Check completed")
        if self.type_label:
            parts.append(self.type_label)
        if s.interrupted:
            parts.append(f"{self.total-s.completed} profiles remain unchecked")
        if self.interactive and explicit_title:
            # Individual fields survive a tiny terminal without truncation.
            for part in parts:
                for field in part.split(self.dot):
                    self.emit(Text(field,overflow="fold"))
        else:
            self.emit(Text(self.dot.join(parts)))
        if self.unknown_failure and not self.options.verbose:
            self.emit(Text("Use --verbose for technical diagnostics."))

    def persistence_lines(self, s):
        if self.options.no_save:
            return [Text("Results not saved")]
        lines = [Text(f"Saved {s.saved}")]
        if s.errors or s.superseded:
            lines.append(Text(f"Errors {s.errors} / Superseded {s.superseded}"))
        return lines

    def elapsed(self, s):
        return (s.ended_at if s.ended_at is not None else self.clock())-self.started

    def title(self,s):
        if s.final:
            return ("Check interrupted" if s.interrupted else "Check completed")+self.dot+self.name
        return "Checking "+self.name

    def heading(self,s,width,elapsed):
        suffix = self.dot+self.type_label if self.type_label else ""
        left = Text(self.title(s))
        truncate(left,max(1,width-len(elapsed)-len(suffix)-2),self.unicode)
        left.append(suffix)
        return pair(left,Text(elapsed),unicode=self.unicode)

    def final_needs_plain(self):
        s=self.snapshot
        _,_,width,height=display_geometry(self.console)
        state = "Check interrupted" if s.interrupted else "Check completed"
        if self.type_label:
            state += self.dot+self.type_label
        essential = [Text(state),
                     Text(f"{s.completed}/{self.total} checked"),
                     Text(f"Pass {s.passed} / Fail {s.failed}"), *self.persistence_lines(s)]
        if s.interrupted:
            essential.append(Text(f"Unchecked {self.total-s.completed}"))
        # Header, progress, counters, unchecked if interrupted, and persistence.
        return height < len(essential) or any(line.cell_len > width for line in essential)

    def preview_fields(self,s):
        waiting=self.total-s.completed-int(s.active is not None)
        fields=[]
        if not s.final or s.interrupted:
            start=s.completed+int(s.active is not None)
            label,status=("Unchecked","UNCHECKED") if s.interrupted else ("Waiting","WAITING")
            fields.append((label,status,waiting,tuple(self.display_name(n) for n in self.targets[start:start+10])))
        fields.extend((("Passed","PASS",s.passed,s.recent_pass),("Failed","FAIL",s.failed,s.recent_fail)))
        return fields

    def previews(self,s,rows,width):
        fields=self.preview_fields(s)
        table=Table.grid(expand=True,padding=(0,1))
        for _ in fields:
            table.add_column(ratio=1,overflow=self.overflow,no_wrap=True)
        # Rich grid collapses adjacent padding; reserve one cell per column
        # for the existing separator and two for the status marker.
        column_width=max(1,width//len(fields)-1)
        table.add_row(*(styled(f"{label} ({count})" if len(f"{label} ({count})")<=column_width else label,status)
                        for label,status,count,_ in fields))
        columns=[]
        for label,status,count,items in fields:
            items=items[:rows] if status in ("WAITING","UNCHECKED") else items[-rows:] if rows else ()
            column=[profile_marker(status,preview_name(n,column_width-2,self.unicode),self.unicode)
                    for n in items]
            if not count:
                column=[Text("—" if self.unicode else "-")]
            if count > len(items):
                hidden=f"+{count-len(items)}"
                verbose=("└ … " if self.unicode else "... ")+hidden+" more"
                short=hidden+" more"
                column.append(styled(verbose if len(verbose)<=column_width else short if len(short)<=column_width else hidden,"UNCHECKED"))
            columns.append(column)
        for index in range(max(map(len,columns))):
            table.add_row(*(col[index] if index<len(col) else Text("") for col in columns))
        return table

    def footer(self,s,width):
        if not s.final:
            if self.saved_label(s).cell_len+len("Ctrl+C to stop")+2<=width:
                return [pair(self.saved_label(s),Text("Ctrl+C to stop"),unicode=self.unicode)]
            return self.persistence_lines(s)
        # Do not truncate persistence status or attach a misleading hint.
        label=self.saved_label(s)
        if label.cell_len>width:
            return self.persistence_lines(s)
        if self.hint and not self.options.no_save and not (s.errors or s.superseded):
            if label.cell_len+len(self.hint)+2<=width:
                return [pair(label,Text(self.hint),unicode=self.unicode)]
        return [label]

    def render(self):
        s=self.snapshot
        geometry=display_geometry(self.console)
        _,_,width,height=geometry
        return container(self.console,self.frame(s,width,height),top=1,geometry=geometry)

    def frame(self,s,width,height):
        elapsed=duration(self.elapsed(s))
        waiting=self.total-s.completed-int(s.active is not None)
        percent=100*s.completed/self.total if self.total else 0
        wait_label,wait_status=("Unchecked","UNCHECKED") if s.interrupted else ("Waiting","WAITING")
        fields=[("Checking",int(s.active is not None),"CHECKING"),("Passed",s.passed,"PASS"),
                ("Failed",s.failed,"FAIL"),(wait_label,waiting,wait_status),("Total",self.total,"UNCHECKED")]
        bar=segments((s.passed,s.failed,self.total-s.completed),("PASS","FAIL","RULE"),
                     width,self.unicode,monochrome=self.monochrome)
        heading=self.heading(s,width,elapsed)
        progress=Text(f"{s.completed}/{self.total} checked" if s.final else f"{s.completed}/{self.total} ({percent:.1f}%)")
        if s.final:
            active=Text(f"{waiting} profiles remain unchecked" if s.interrupted else f"All {self.total} profiles checked")
        else:
            active=pair(profile_marker("CHECKING",self.display_name(s.active),self.unicode)
                        if s.active else Text("—" if self.unicode else "-"),
                        Text(f"Checking{self.dot}{self.clock()-s.active_since:.1f}s" if s.active else ""),
                        unicode=self.unicode)
        footer=self.footer(s,width)
        # A natural-width counter row is possible without forcing equal ratios.
        counter_width=sum(max(len(label),len(str(self.total))) for label,_,_ in fields)+2*len(fields)
        if width>=counter_width and height>=14 and all(line.cell_len<=width for line in self.persistence_lines(s)):
            base=[heading,pair(Text("Progress"),Text(f"{s.completed} / {self.total}{self.dot}{percent:.1f}%"),
                              unicode=self.unicode),bar,compact_counters(fields,self.total),
                  rule(width,self.unicode),active,rule(width,self.unicode)]
            # Base uses eight physical rows; preview header + hidden line
            # and final rule/footer are reserved before selecting actual rows.
            extra=[]
            if s.final and self.unknown_failure and not self.options.verbose and width>=42 and height>=23:
                extra=[Text("Use --verbose for technical diagnostics.")]
            rows=min(10,max(0,height-11-len(footer)-len(extra)))
            return Group(*base,self.previews(s,rows,width),rule(width,self.unicode),*footer,*extra)

        # Compact view uses the same snapshot and categories, with essential
        # counters/persistence first. Drop decoration before reducing previews.
        label=Text(self.title(s))
        suffix=self.dot+self.type_label if self.type_label else ""
        truncate(label,max(1,width-len(suffix)),self.unicode)
        label.append(suffix)
        if label.cell_len+len(self.dot)+len(elapsed)<=width:
            label.append(self.dot+elapsed)
        count=Text.assemble(styled(f"Pass {s.passed}","PASS")," / ",styled(f"Fail {s.failed}","FAIL"))
        lines=[label,progress,count]
        if s.interrupted:
            lines.append(Text(f"Unchecked {waiting}"))
        elif not s.final:
            lines.append(Text(f"Checking {int(s.active is not None)} / Wait {waiting}"))
        if not s.final and s.active:
            lines.append(Text(("▶ " if self.unicode else "> ")+self.display_name(s.active)))
        compact_footer=self.persistence_lines(s) if (s.errors or s.superseded or s.final) else footer
        # Preserve numeric counters and the persistence footer at tiny heights.
        if len(lines)+len(compact_footer)>height:
            lines=lines[:max(1,height-len(compact_footer))]
        room=height-len(lines)-len(compact_footer)
        preview_width=26 if s.final and not s.interrupted else 36
        if room>=4 and not s.final and width>=preview_width:
            lines.append(bar)
            room-=1
        if room>=3 and width>=preview_width:
            lines.append(self.previews(s,min(10,room-2),width))
        else:
            if room>=1 and not s.final:
                lines.append(bar)
            elif room>=1 and s.final and not (s.errors or s.superseded or self.options.no_save) and self.hint and width>=len(self.hint):
                compact_footer=compact_footer+[Text(self.hint)]
        lines+=compact_footer
        result=[]
        for line in lines:
            if isinstance(line,Text):
                line=truncate(Text(line.plain,spans=line.spans,no_wrap=True,overflow=self.overflow),width,self.unicode)
            result.append(line)
        return Group(*result)
