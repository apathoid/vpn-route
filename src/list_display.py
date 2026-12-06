"""Offline grouped list and summary; renderer has no state or network authority."""
from collections import Counter
from datetime import datetime, timezone

from rich.table import Table
from rich.box import Box
from rich.text import Text

from check_display import (COLORS, console_for, mark, pair, rule, segments,
                           styled, unicode_ok, check_type_label, display_geometry, human_print,
                           is_tty, compact_counters)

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


def detail(row, dot):
    result = row["result"]
    fields = []
    if row.get("configuration_unavailable"):
        fields.append("Profile configuration unavailable")
    if result:
        if row["status"] == "STALE":
            fields.append("Previous: " + result["outcome"])
            if row.get("stale_reason"):
                fields.append(row["stale_reason"])
        fields.append(context(result).replace(" · ", dot))
    return dot.join(fields)


def plain(rows, groups, options, console, unicode, now, unavailable, *, interactive=False):
    dot = " · " if unicode else " | "
    dash = "—" if unicode else "-"
    def emit(value):
        human_print(console,value if isinstance(value,Text) else Text(value),interactive=interactive)
    label = check_type_label(options)
    suffix = dot+label if label else ""
    if options.summary:
        emit("Summary"+suffix)
    emit(f"{len(rows)} profiles{dot}{len(groups)} groups"+("" if options.summary else suffix))
    if unavailable:
        emit("Last check results unavailable")
    else:
        total = counts(rows)
        emit(dot.join(f"{total[s]} {TITLES[s].lower()}" for s in STATUSES))
    for key, items in groups:
        c = counts(items)
        if options.summary:
            line = Text(group_name(key) + dot + f"{len(items)} total" + dot)
            line.append(dot.join(f"{c[s]} {TITLES[s].lower()}" for s in STATUSES) + dot)
            line.append_text(segments([c[s] for s in STATUSES], STATUSES, 20, unicode,
                                     monochrome=console.no_color or console.color_system is None))
            line.append(f" {100*c['PASS']/len(items):.1f}%")
            emit(line)
            continue
        emit("")
        emit(group_name(key) + dot + f"{len(items)} profiles")
        name_width = max(len(row["name"].rpartition("/")[2]) for row in items)
        type_width = max(len(row["type"]) for row in items)
        for row in items:
            status, result = row["status"], row["result"]
            text = (mark(status,unicode) + " " + (dash if status == "UNCHECKED" else status)
                    if status in STATUSES else "Unavailable")
            checked = relative_time(result["completed_at"], now) if result else dash
            if not unicode:
                checked = checked.replace("—", "-")
            line = Text(f"  {row['name'].rpartition('/')[2]:<{name_width}}  {row['type']:<{type_width}}  ")
            line.append(f"{text:<11}", COLORS[status])
            line.append("  " + checked)
            emit(line)
            if options.verbose and (result or row.get("configuration_unavailable")):
                emit("    " + detail(row, dot))


def render(rows, options, stream, *, unavailable=False, now=None, console=None, output="table"):
    console = console or console_for(stream, options.color)
    unicode = unicode_ok(stream)
    dot = " · " if unicode else " | "
    dash = "—" if unicode else "-"
    now = now or datetime.now(timezone.utc)
    interactive = is_tty(stream)
    def emit(value=None):
        if interactive:
            human_print(console,value,interactive=True)
        elif value is None:
            console.print()
        else:
            console.print(value)
    if interactive:
        console.print()
    if not rows:
        emit(Text("No profiles match the selected filters."))
        return
    groups = group_rows(rows)
    if output == "plain":
        return plain(rows, groups, options, console, unicode, now, unavailable, interactive=interactive)
    width = display_geometry(console)[2] if interactive else console.width
    label = check_type_label(options)
    suffix = dot+label if label else ""
    if options.summary:
        emit(Text("Summary"+suffix))
        table = Table(box=Box("    \n    \n    \n    \n────\n    \n    \n    ") if unicode else Box("    \n    \n    \n    \n----\n    \n    \n    "), show_edge=False, expand=True, padding=(0,1))
        table.add_column("Group", ratio=2, overflow="fold")
        for label in ("Total","Pass","Fail","Unknown","Stale"):
            table.add_column(label,justify="right",ratio=1,overflow="fold")
        for key,items in groups:
            c = counts(items)
            table.add_row(Text(group_name(key)),str(len(items)),*(str(c[s]) for s in STATUSES))
        table.add_section()
        total = counts(rows)
        table.add_row("Total",str(len(rows)),*(str(total[s]) for s in STATUSES))
        emit(table)
        emit()
        bars=Table.grid(expand=True)
        bars.add_column(ratio=2,overflow="fold")
        bars.add_column(ratio=4,overflow="fold")
        bars.add_column(justify="right",overflow="fold")
        bar_width=max(1,int(width*.55)-8)
        stacked = any(len(group_name(key)) > max(1,width//4-3) for key,_ in groups)
        for key,items in groups:
            c=counts(items)
            bar=segments([c[s] for s in STATUSES],STATUSES,bar_width,unicode,
                         monochrome=console.no_color or console.color_system is None)
            percent=Text(f"{100*c['PASS']/len(items):.1f}%")
            if stacked:
                emit(Text(group_name(key),overflow="fold"))
                emit(pair(bar,percent,unicode=unicode))
            else:
                bars.add_row(Text(group_name(key)),bar,percent)
        if not stacked:
            emit(bars)
        return
    emit(Text(f"{len(rows)} profiles{dot}{len(groups)} groups"+suffix))
    emit()
    if unavailable:
        emit(Text("Last check results unavailable"))
    else:
        total = counts(rows)
        fields=[(TITLES[s],total[s],s) for s in STATUSES]
        if sum(max(len(label),len(str(len(rows))))+2 for label,_,_ in fields)<=width:
            emit(compact_counters(fields,len(rows)))
        else:
            emit(Text(dot.join(f"{value} {label.lower()}" for label,value,_ in fields),overflow="fold"))
    emit(rule(width,unicode))
    for key,items in groups:
        c=counts(items)
        info=[f"{len(items)} profiles"]
        if not unavailable:
            info.extend(f"{c[s]} {TITLES[s].lower()}" for s in STATUSES if c[s])
        name = group_name(key)
        stats = dot.join(info)
        # Keep both full strings with at least two separating cells.
        heading = Text(name,style="bold",overflow="fold")
        statistics = Text(stats,overflow="fold")
        if heading.cell_len+statistics.cell_len+2<=width:
            emit(pair(heading,statistics,unicode=unicode))
        else:
            emit(heading)
            emit(statistics)
        table=Table(box=None,expand=True,padding=(0,1))
        table.add_column("Profile",ratio=3,overflow="fold")
        table.add_column("Type",ratio=2,overflow="fold")
        table.add_column("Last check",ratio=2,overflow="fold")
        table.add_column("Checked",ratio=2,overflow="fold")
        for row in items:
            status,result=row["status"],row["result"]
            text=(mark(status,unicode)+" "+(dash if status=="UNCHECKED" else status)
                  if status in STATUSES else "Unavailable")
            checked=relative_time(result["completed_at"],now) if result else dash
            if not unicode:
                checked=checked.replace("—","-")
            last=styled(text,status)
            if options.verbose and (result or row.get("configuration_unavailable")):
                last.append("\n"+detail(row, dot),style="default")
            table.add_row(Text(row["name"].rpartition("/")[2]),Text(row["type"]),last,Text(checked))
        emit(table)
        emit()
