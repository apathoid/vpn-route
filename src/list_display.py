"""Offline grouped list and summary; renderer has no state or network authority."""
from collections import Counter
from datetime import datetime, timezone

from rich.table import Table
from rich.box import Box
from rich.text import Text

from check_display import (COLORS, console_for, mark, pair, rule, segments,
                           styled, unicode_ok)

STATUSES = ("PASS","FAIL","UNCHECKED","STALE")
TITLES = {"PASS":"Passed","FAIL":"Failed","UNCHECKED":"Unchecked","STALE":"Stale"}


def group_name(key):
    return "Ungrouped" if not key else "Ungrouped/" if key=="Ungrouped" else key


def group_rows(rows):
    groups = {}
    for row in rows:
        key = row["name"].rpartition("/")[0]
        groups.setdefault(key, []).append(row)
    return [(key,groups[key]) for key in sorted(groups)]


def counts(rows):
    return Counter(row["status"] for row in rows)


def relative_time(value, now):
    if not value:
        return "—"
    try:
        elapsed = max(0,(now-datetime.fromisoformat(value)).total_seconds())
    except (ValueError,TypeError):
        return "—"
    if elapsed < 60:
        return "Just now"
    if elapsed < 3600:
        return f"{int(elapsed//60)}m ago"
    if elapsed < 86400:
        return f"{int(elapsed//3600)}h ago"
    if elapsed < 172800:
        return "Yesterday"
    return f"{int(elapsed//86400)}d ago"


def context(result):
    fields = [result["completed_at"],f"{result['duration_ms']/1000:.2f}s",
              f"exit {result['exit_code']}",f"timeout {result['timeout_seconds']}s"]
    if result["mode"]:
        fields.extend((result["mode"],"custom URL" if result["custom_url"] else "default URL"))
    else:
        fields.append("ICMP endpoint reachability")
    if result["reason"]:
        fields.append(result["reason"])
    return " · ".join(fields)


def render(rows, options, stream, *, unavailable=False, now=None, console=None):
    console = console or console_for(stream, options.color)
    unicode = unicode_ok(stream)
    dot = " · " if unicode else " | "
    dash = "—" if unicode else "-"
    now = now or datetime.now(timezone.utc)
    if not rows:
        console.print(Text("No profiles match the selected filters."))
        return
    groups = group_rows(rows)
    width = console.width
    if options.summary:
        console.print(Text("VPN profiles"+dot+"Summary"))
        table = Table(box=Box("    \n    \n    \n    \n────\n    \n    \n    ") if unicode else Box("    \n    \n    \n    \n----\n    \n    \n    "), show_edge=False, expand=True, padding=(0,1))
        table.add_column("Group", ratio=2)
        for label in ("Total","Pass","Fail","Unknown","Stale"):
            table.add_column(label,justify="right",ratio=1)
        for key,items in groups:
            c = counts(items)
            table.add_row(Text(group_name(key)),str(len(items)),*(str(c[s]) for s in STATUSES))
        table.add_section()
        total = counts(rows)
        table.add_row("Total",str(len(rows)),*(str(total[s]) for s in STATUSES))
        console.print(table)
        console.print()
        bars=Table.grid(expand=True)
        bars.add_column(ratio=2,overflow="ellipsis",no_wrap=True)
        bars.add_column(ratio=4)
        bars.add_column(justify="right")
        bar_width=max(1,int(width*.55)-8)
        for key,items in groups:
            c=counts(items)
            bars.add_row(Text(group_name(key)),segments([c[s] for s in STATUSES],STATUSES,bar_width,unicode),
                         Text(f"{100*c['PASS']/len(items):.1f}%"))
        console.print(bars)
        return
    console.print(Text("VPN profiles"))
    label = "ICMP endpoint reachability" if options.ping_server else "VPN connectivity"
    console.print(Text(f"{len(rows)} profiles{dot}{len(groups)} groups{dot}Last check: {label}"))
    console.print()
    if unavailable:
        console.print(Text("Last check results unavailable"))
    else:
        table = Table.grid(expand=True)
        for _ in STATUSES:
            table.add_column(ratio=1)
        total = counts(rows)
        table.add_row(*(styled(TITLES[s],s) for s in STATUSES))
        table.add_row(*(Text(str(total[s])) for s in STATUSES))
        console.print(table)
    console.print(rule(width,unicode))
    for key,items in groups:
        c=counts(items)
        info=[f"{len(items)} profiles"]
        if not unavailable:
            info.extend(f"{c[s]} {TITLES[s].lower()}" for s in STATUSES if c[s])
        console.print(pair(Text(group_name(key),style="bold"),Text(dot.join(info))))
        table=Table(box=None,expand=True,padding=(0,1))
        table.add_column("Profile",ratio=3)
        table.add_column("Type",ratio=2)
        table.add_column("Last check",ratio=2)
        table.add_column("Checked",ratio=2)
        for row in items:
            status,result=row["status"],row["result"]
            text=(mark(status,unicode)+" "+(dash if status=="UNCHECKED" else status)
                  if status in STATUSES else "Unavailable")
            checked=relative_time(result["completed_at"],now) if result else dash
            if not unicode:
                checked=checked.replace("—","-")
            last=styled(text,status)
            if options.verbose and result:
                if status=="STALE":
                    last.append(f" (previous {result['outcome']})")
                last.append("\n"+context(result).replace(" · ",dot),style="default")
            table.add_row(Text(row["name"].rpartition("/")[2]),Text(row["type"]),last,Text(checked))
        console.print(table)
        console.print()
