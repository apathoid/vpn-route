"""Rich presentation of sequential checks, without execution or persistence."""
from collections import deque
from dataclasses import dataclass
import os
import time

from rich.console import Console, Group
from rich.live import Live
from rich.table import Table
from rich.text import Text

COLORS = {"PASS": "#55b875", "FAIL": "#df6262", "CHECKING": "#e6c45a",
          "WAITING": "#65b9df", "UNCHECKED": "#9ca3af", "STALE": "#d5a333",
          "RULE": "#363b42", "UNAVAILABLE": "#9ca3af"}
SYMBOLS = {"PASS": ("✓", "+"), "FAIL": ("×", "x"), "CHECKING": ("◌", ">"),
           "WAITING": ("·", "."), "UNCHECKED": ("○", "o"), "STALE": ("~", "~")}


def terminal(stream):
    return bool(getattr(stream, "isatty", lambda: False)()) and os.environ.get("TERM") != "dumb"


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
    return Console(file=stream, force_terminal=terminal(stream) or enabled, no_color=not enabled,
                   color_system=("standard" if os.environ.get("TERM")=="dumb" else "auto") if enabled else None, markup=False,
                   highlight=False, **kwargs)


def mark(status, unicode):
    return SYMBOLS[status][0 if unicode else 1]


def styled(value, status):
    return Text(str(value), style=COLORS[status])


def check_type_label(options):
    return "ICMP endpoint reachability" if getattr(options, "ping_server", False) else "VPN connectivity"


def profile_marker(status, name, unicode):
    label = Text()
    label.append(mark(status, unicode), COLORS[status])
    label.append(" " + name)
    return label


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

    def display_name(self, name):
        return name[len(self.name)+1:] if self.group and name.startswith(self.name+"/") else name

    def __enter__(self):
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
            self.console.print(Text(f"Checking {self.name}{self.dot}{self.total} "
                                    + ("profile" if self.total == 1 else "profiles") + self.dot + self.type_label), soft_wrap=True)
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
                self.print_summary(explicit_title=True)

    def warn(self, message):
        self.console.print(Text("vpn-route: " + safe_message(message, self.stream)), soft_wrap=True)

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
            self.console.print(line, soft_wrap=True)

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
        self.snapshot = replace(self.snapshot, active=None, final=True, interrupted=interrupted)
        if self.live is None:
            self.print_summary()

    def print_summary(self, *, explicit_title=False):
        s = self.snapshot
        parts = [f"{s.passed} passed", f"{s.failed} failed",
                 f"{s.completed}/{self.total} checked", f"{self.clock()-self.started:.2f}s",
                 self.saved_text(s, final_label=False)]
        if s.interrupted or explicit_title:
            parts.insert(0, "Check interrupted" if s.interrupted else "Check completed")
        if explicit_title:
            parts.append(self.type_label)
        self.console.print(Text(self.dot.join(parts)), soft_wrap=True)
        if self.unknown_failure and not self.options.verbose:
            self.console.print(Text("Use --verbose for technical diagnostics."), soft_wrap=True)

    def persistence_lines(self, s):
        if self.options.no_save:
            return [Text("Results not saved")]
        lines = [Text(f"Saved {s.saved}")]
        if s.errors or s.superseded:
            lines.append(Text(f"Errors {s.errors} / Superseded {s.superseded}"))
        return lines

    def final_needs_plain(self):
        s = self.snapshot
        width, height = self.console.size
        essential = [Text("Check interrupted" if s.interrupted else "Check completed"),
                     Text(f"{s.completed}/{self.total} checked"),
                     Text(f"Pass {s.passed} / Fail {s.failed}"), *self.persistence_lines(s)]
        if s.interrupted:
            essential.append(Text(f"Unchecked {self.total-s.completed}"))
        return height < 7 or any(line.cell_len > width for line in essential)

    def render(self):
        s = self.snapshot
        width, height = self.console.size
        elapsed = duration(self.clock()-self.started)
        if s.final:
            return self.final(s, width, height, elapsed)
        waiting = self.total-s.completed-int(s.active is not None)
        percent = 100*s.completed/self.total if self.total else 0
        title = f"vpn-route{self.dot}Checking {self.name if self.group else self.name.rpartition(chr(47))[2]}"
        if width < 76 or height < 18:
            heading = Text(f"Checking {self.name}", overflow=self.overflow, no_wrap=True)
            truncate(heading, max(1,width-len(elapsed)-len(self.dot)), self.unicode)
            heading.append(self.dot+elapsed)
            lines = [
                heading,
                Text(self.type_label, overflow=self.overflow, no_wrap=True),
                Text(f"{s.completed}/{self.total} ({percent:.1f}%)"),
                Text.assemble(styled(f"{'▶' if self.unicode else '>'} Checking {int(s.active is not None)}", "CHECKING"),
                              "    ", styled(f"{'Ⅱ ' if self.unicode else ''}Waiting {waiting}", "WAITING")),
                Text.assemble(styled(f"{mark('PASS',self.unicode)} Passed {s.passed}", "PASS"),
                              "    ", styled(f"{mark('FAIL',self.unicode)} Failed {s.failed}", "FAIL")),
                Text(f"{'▶' if self.unicode else '>'} {self.display_name(s.active)}" if s.active else "",
                     overflow=self.overflow, no_wrap=True),
                Text(self.saved_text(s)+self.dot+"Ctrl+C to stop", overflow=self.overflow, no_wrap=True)]
            if width < 40:
                lines = [lines[0], lines[1], lines[2],
                         Text(f"Checking {int(s.active is not None)} / Wait {waiting}"),
                         Text(f"Pass {s.passed} / Fail {s.failed}"),
                         lines[5],
                         Text(f"Saved {s.saved} / Err {s.errors}" if not self.options.no_save else "Results not saved"),
                         Text(f"Superseded {s.superseded}" if s.superseded else "Ctrl+C to stop")]
            if height < len(lines) or s.errors or s.superseded:
                # Reserve room for persistence failures ahead of decoration.
                core = [lines[2], lines[4], *self.persistence_lines(s), lines[5]]
                if height >= len(lines) and (s.errors or s.superseded):
                    core = [heading, lines[1], *core]
                lines = core
            return Group(*(truncate(Text(line.plain, spans=line.spans, no_wrap=True, overflow=self.overflow),
                                     max(1,width), self.unicode) for line in lines[:max(1,height)]))
        counters = Table.grid(expand=True)
        for _ in range(5):
            counters.add_column(ratio=1, justify="center", overflow="fold")
        counters.add_row(*(styled(label, status) for label,status in
                           (("Checking","CHECKING"),("Passed","PASS"),("Failed","FAIL"),
                            ("Waiting","WAITING"),("Total","UNCHECKED"))))
        counters.add_row(*(styled(value,status) for value,status in zip(
            (int(s.active is not None),s.passed,s.failed,waiting,self.total),
            ("CHECKING","PASS","FAIL","WAITING","UNCHECKED"))))
        active = pair(profile_marker("CHECKING",self.display_name(s.active),self.unicode)
                      if s.active else Text("—" if self.unicode else "-"),
                      Text(f"Checking{self.dot}{self.clock()-s.active_since:.1f}s" if s.active else ""), unicode=self.unicode)
        rows = max(1, min(10, height-14))
        previews = Table.grid(expand=True, padding=(0,1))
        for _ in range(3):
            previews.add_column(ratio=1, overflow=self.overflow, no_wrap=True)
        previews.add_row(styled(f"Waiting ({waiting})","WAITING"),
                         styled(f"Passed ({s.passed})","PASS"),
                         styled(f"Failed ({s.failed})","FAIL"))
        start = s.completed+int(s.active is not None)
        values = (tuple(self.display_name(n) for n in self.targets[start:start+rows]),
                  s.recent_pass[-rows:],s.recent_fail[-rows:])
        counts = (waiting,s.passed,s.failed)
        columns = []
        for items,count,status in zip(values,counts,("WAITING","PASS","FAIL")):
            column = [profile_marker(status,n,self.unicode) for n in items]
            if not column:
                column = [Text("—" if self.unicode else "-")]
            if count > len(items):
                column.append(styled(("└ … " if self.unicode else "... ")+f"+{count-len(items)} more","UNCHECKED"))
            columns.append(column)
        for index in range(max(map(len,columns))):
            previews.add_row(*(col[index] if index<len(col) else Text("") for col in columns))
        return Group(pair(Text(title),Text(elapsed),unicode=self.unicode),
                     Text(self.type_label),
                     pair(Text("Progress"),Text(f"{s.completed} / {self.total}{self.dot}{percent:.1f}%"),unicode=self.unicode),
                     segments((s.passed,s.failed,self.total-s.completed),("PASS","FAIL","RULE"),width,self.unicode,monochrome=self.monochrome),
                     counters,rule(width,self.unicode),active,rule(width,self.unicode),
                     previews,rule(width,self.unicode),
                     pair(self.saved_label(s),Text("Ctrl+C to stop"),unicode=self.unicode))

    def final(self, s, width, height, elapsed):
        title = ("Check interrupted" if s.interrupted else "Check completed")+self.dot+self.name
        counts = Table.grid(expand=True)
        fields = [("Passed",s.passed,"PASS"),("Failed",s.failed,"FAIL")]
        if s.interrupted:
            fields.append(("Unchecked",self.total-s.completed,"UNCHECKED"))
        fields.append(("Total",self.total,"UNCHECKED"))
        for _ in fields:
            counts.add_column(ratio=1, overflow="fold")
        counts.add_row(*(styled(label,status) for label,_,status in fields))
        counts.add_row(*(styled(count,status) for _,count,status in fields))
        if not s.interrupted and self.total:
            counts.add_row(*(Text(f"{100*count/self.total:.1f}%" if label!="Total" else "")
                             for label,count,_ in fields))
        lines = [pair(Text(title),Text(elapsed),unicode=self.unicode),Text(self.type_label),counts]
        if s.interrupted:
            lines += [self.saved_label(s),Text(f"{self.total-s.completed} profiles remain unchecked")]
        else:
            lines += [segments((s.passed,s.failed),("PASS","FAIL"),width,self.unicode,monochrome=self.monochrome),
                      Text(f"{100*s.completed/self.total:.0f}% checked" if self.total else "0% checked"),
                      self.saved_label(s)]
        if self.hint and not self.options.no_save and not (s.errors or s.superseded):
            lines.append(Text("View results: "+self.hint if s.interrupted else "View full results: "+self.hint))
        if self.unknown_failure and not self.options.verbose:
            lines.append(Text("Use --verbose for technical diagnostics."))
        if width < 76 or height < 12:
            progress = f"{s.completed}/{self.total} checked"
            with_elapsed = progress+self.dot+elapsed
            lines = [Text("Check interrupted" if s.interrupted else "Check completed"),
                     Text(self.type_label),
                     Text(with_elapsed if len(with_elapsed)<=width else progress),
                     Text.assemble(styled(f"Pass {s.passed}","PASS")," / ",styled(f"Fail {s.failed}","FAIL")),
                     Text(f"Unchecked {self.total-s.completed}" if s.interrupted else "100% checked"),
                     Text("Results not saved" if self.options.no_save else f"Saved {s.saved}"),
                     Text(f"Errors {s.errors} / Superseded {s.superseded}") if s.errors or s.superseded else Text("")]
            if height < 7:
                lines = [lines[0],Text(f"{s.completed}/{self.total} checked"),lines[3],*self.persistence_lines(s)]
            return Group(*(truncate(Text(line.plain, spans=line.spans, no_wrap=True, overflow=self.overflow),
                                     max(1,width), self.unicode) for line in lines[:max(1,height)]))
        return Group(*lines)
