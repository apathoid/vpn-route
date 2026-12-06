# C04 — Check Dashboard, Persistent Results & CLI Presentation

Approved implementation plan. Scope C04.0–C04.13; acceptance C04-E01–C04-E40 (strengthened by architecture review). Branch: `feature/check-dashboard`. Implementation baseline: `2516cf54e96e4dccbaa4d8e0e700398acd165f81` (C03 merged, PR #2). This document authorizes the scoped implementation, not acceptance or merge. Current product contracts remain unchanged until implementation.

## 1. Objective and boundaries

Improve visibility of sequential checks (including 400+ profiles), persist the last result of each profile and check type immediately, and make list the unified offline view of the catalog and last checks. Implement the approved UI references below, not an alternative design.

Follow [AGENTS](../../AGENTS.md), [reasoning](../../.agents/REASONING.md), [engineering guidance](../../.agents/engineering/README.md), [architecture](../ARCHITECTURE.md), [CLI](../CLI.md), [diagnostics](../DIAGNOSTICS.md), [security](../SECURITY.md), [subscriptions](../SUBSCRIPTIONS.md), [status](STATUS.md) and [product matrix](../../tests/ACCEPTANCE_MATRIX.md).

Backend-first: native curl/ping, vopono, WG/AWG, sing-box, nftables, iproute2 and DNS mechanisms retain ownership. Check remains sequential; preserve exact HTTP GET, redirect, timeout, DNS, IPv4, proxy bypass, shared/isolated and ICMP semantics, including runtime/cleanup failure. No new network probe, route, fallback, endpoint parser, readiness condition or backend restriction. Profile-agnostic: use the existing profiles(), profile_name(), check_targets(), capture_profile(), profile_digest() and logical name + canonical directory identity. No special provider/source/group handling; manual, managed and composite use the same presentation and state. No additional privilege, root state, sudo rule, helper protocol or TTY relay. Ordinary run preserves argv, direct controlling TTY, inherited stdin/stdout/stderr, signals and application exit status. Shared manager retains ownership; never stop unrelated sessions for a check.

No scheduler, parallel checks, background service, universal subprocess supervisor, event bus, task registry, new runtime layer, ORM, full TUI, retry/failover, automatic health-based admission, ranking by latency, historical journal, TTL or automatic cleanup of removed result rows. No check results command. Do not modify session.sh, privileged.sh, composite helpers, subscription converter, native versions or network policy for presentation convenience. Investigate actual defects separately; justify any necessary local change. Do not run real privileged network tests outside an explicitly authorized test environment.

## 2. CLI and outcome contracts

```text
vpn-route check [existing options] PROFILE [PATH ...]
    --output {auto,dashboard,plain}  (default auto)
    --verbose
    --no-save

vpn-route list [PROFILE | GROUP [PATH ...]]
    --group
    [--passed | --failed | --unchecked | --stale]
    --ping-server
    --summary
    --verbose
    --output {auto,table,plain,tsv}   (default auto)
    --color {auto,always,never}
    --no-color
```

All existing check options and validation remain, including --group, --url, --timeout 1–60, --shared, --ping-server and color alias. Resolve exact profile before recursive group unless --group. Slash and space forms equivalent; group selection uses component boundary, not arbitrary prefix. list without selection enumerates whole catalog; --group requires selection; unknown explicit selection is an error. Empty catalog and zero matches are successful empty results. No reserved name Ungrouped or results.

Check auto selects dashboard on suitable stderr TTY, otherwise plain; independent of number of profiles. Explicit dashboard on unsupported terminal falls back to plain with a short warning. --verbose ALWAYS uses plain (explicit dashboard gets concise explanation). VPN_ROUTE_DEBUG_TIMING=1 also uses plain, with existing opt-in timing; if dashboard requested, explain fallback. Color and cursor capability separate: preserve --color always/never/auto, --no-color, NO_COLOR, CLICOLOR=0, TERM=dumb behavior; no cursor controls in plain. Unicode fallback for non-Unicode streams. Render check presentation on stderr; preserve existing native diagnostic streams in verbose/timing paths (including ICMP and curl stdout). No new machine check protocol; document compact output change and verbose usage.

PASS/FAIL are actual final outcomes of this check, not general server health. VPN means selected resource reachable through selected policy and existing runtime outcome; ICMP host endpoint reply does not prove VPN handshake, port or routing. Composite result retains existing aggregate semantics; do not claim both routes were tested by one URL. Keep actual check duration separate from network latency. Individual result retains original nonzero code; group continues after ordinary failures, returns 1 if any failed. Cancellation: SIGINT 130; handle SIGTERM consistently as termination (143 where controlled), not an ordinary failed server. Storage start failure returns 1 without network; save failure returns 1 if network outcome would be zero, otherwise preserve existing nonzero single-check code/aggregate. Superseded writes are not I/O errors; explain and count separately, not as FAIL or saved. Cancellation takes precedence over persistence errors. --no-save is explicit ephemeral check: no DB import/open/create/read/reset/write; existing results intentionally remain unchanged, footer states not saved, no suggestion that list shows this run.

list auto: TTY stdout -> table; non-TTY -> exact old TSV unless --summary or --verbose (plain). Explicit table/plain supported even on redirected stdout, no live controls. Explicit TSV is byte-compatible: full logical name TAB existing kind newline, sorted existing catalog order, no header or ANSI, including --color always. No result columns in TSV. Status filters apply to TSV; --ping-server selects check type for status filters (without filter TSV still lists same names/kinds). Reject explicit TSV + summary or verbose before effects. Filter statuses mutually exclusive; summary + filter summarizes filtered set; counts reflect selected/filtered profiles, no empty groups. list outputs to stdout; diagnostics to stderr. Unfiltered TSV bypasses check state/freshness, including group-only selection. Help and __complete bypass Rich/SQLite and new fingerprint work.

## 3. Mandatory visual contract

English UI. Use Rich Live, Table.grid/Table, Text, Group and standard rendering tools; no custom terminal framework or alternate-screen TUI. References below are normative cell-layout equivalents of the approved chat mockups (not fabricated implementation screenshots). Preserve order, content, status colors, relative proportions, minimal horizontal rules, alignment, spacing, no heavy boxes. Fit actual terminal; no forced background or font/pixel imitation. Use terminal foreground for primary text, muted secondary text and readable accents; true-color dark reference: foreground #e5e7eb, secondary/unchecked #9ca3af, passed #55b875, failed #df6262, checking #e6c45a, waiting #65b9df, stale #d5a333, rules/remaining #363b42. Rich adapts limited colors; inherit default foreground on light/unknown themes, no theme detection subsystem. Status is distinguishable without color.

### 3.1 Running dashboard (wide reference)

```text
vpn-route · Checking xeovo                                  02m 34s
Progress                                           144 / 420 · 34.3%
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Checking       Passed         Failed         Waiting        Total
   1            126             18             275           420
────────────────────────────────────────────────────────────────────
◌ netherlands-04                                    Checking · 1.8s
────────────────────────────────────────────────────────────────────
Waiting (275)          Passed (126)           Failed (18)
· netherlands-05       ✓ finland-01           × austria-02
· netherlands-06       ✓ finland-02           × belgium-03
· netherlands-07       ✓ france-01            × estonia-01
· norway-01            ✓ germany-01           × finland-03
· norway-02            ✓ germany-02           × france-04
· poland-01            ✓ germany-03           × france-05
· poland-02            ✓ latvia-01            × germany-04
· poland-03            ✓ latvia-02            × germany-05
· sweden-01            ✓ netherlands-01       × italy-02
· sweden-02            ✓ netherlands-02       × netherlands-03
└ … +265 more          └ … +116 more          └ … +8 more
────────────────────────────────────────────────────────────────────
✓ 144 results saved                                  Ctrl+C to stop
```

Progress bar segments in order green passed (126/420), red failed (18/420), muted remaining (276/420); percentages are completed/total, not success rate. Total = waiting + checking + passed + failed; checking 0 or 1. Current profile activity and elapsed monotonic time; only truthful stage, default Checking, no parsing arbitrary child logs or invented phases. Waiting first 10 in existing check order, passed/failed last 10 each in chronological order, newest at bottom. Hidden count exact category count minus shown; empty category —; relative names only when unambiguous. Limit only display. Reduce rows for short terminal; switch compact on narrow terminal; never overflow, scroll continuously or fail check due to size. Re-render using Rich's normal refresh at a few frames/s, including elapsed during blocking check, no own scheduler. Use consistent snapshot of counters/render state.

### 3.2 Single profile (same component)

```text
vpn-route · Checking germany-reality                        00m 02s
Progress                                               0 / 1 · 0.0%
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Checking       Passed         Failed         Waiting        Total
   1             0               0               0             1
────────────────────────────────────────────────────────────────────
◌ xeovo/germany-reality                             Checking · 2.1s
────────────────────────────────────────────────────────────────────
Waiting (0)            Passed (0)             Failed (0)
—                      —                      —
────────────────────────────────────────────────────────────────────
0 results saved                                      Ctrl+C to stop
```

### 3.3 Compact fallback

```text
Checking xeovo · 02m 34s
144/420 (34.3%)
▶ Checking 1    Ⅱ Waiting 275
✓ Passed 126    × Failed 18
▶ netherlands-04
144 results saved · Ctrl+C to stop
```

At extreme dimensions prioritize counters/progress, use ellipsis for names. No separate single-profile renderer.

### 3.4 Final states

```text
Check completed · xeovo                                     08m 42s

Passed                 Failed                 Total
356                    64                     420
84.8%                  15.2%
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
100% checked
✓ All 420 results saved
View full results: vpn-route list xeovo
```

```text
Check interrupted · xeovo                                   02m 34s

Passed          Failed          Unchecked        Total
126             18              276              420
✓ 144 results saved
276 profiles remain unchecked
View results: vpn-route list xeovo
```

Completed does not mean all PASS. Leave final compact render visible, no long repeated summary. Interrupted Unchecked refers to not completed in this invocation (other runs may own persisted state). In no-save show Results not saved; on save failure/supersession show accurate completed/saved/not saved counts and warning; no false all saved claim. Saved means commits by this invocation, not immunity to later reset. Final list hint must preserve selected path, --group on collision/forced selection, --ping-server for ICMP; omit or qualify on no-save/errors/concurrency. Restore cursor even on exceptions.

### 3.5 Plain reference

```text
Checking xeovo · 8 profiles
[01/08] ✓ PASS finland-01       0.82s
[02/08] × FAIL france-01        5.00s · Timeout
[03/08] ✓ PASS germany-01       1.24s
[04/08] ✓ PASS germany-02       0.95s
[05/08] ✓ PASS latvia-01        1.12s
[06/08] ✓ PASS netherlands-01   1.18s
[07/08] ✓ PASS norway-01        0.91s
[08/08] × FAIL sweden-02        5.00s
6 passed · 2 failed · 8/8 checked · 16.22s · 8 results saved
```

One line per completed check, fixed width index from total, safe known reason only. No raw technical wall, no repeated lists. Verbose adds existing approved diagnostics; do not expose raw private backend logs.

### 3.6 Grouped list reference

```text
VPN profiles
425 profiles · 3 groups · Last check: VPN connectivity

Passed            Failed            Unchecked         Stale
356               44                20                5
────────────────────────────────────────────────────────────────────
Ungrouped                              2 profiles · 2 passed
Profile                 Type          Last check       Checked
personal                AmneziaWG     ✓ PASS           1h ago
work                    WireGuard     ✓ PASS           1h ago

xeovo-awg                              3 profiles · 2 passed · 1 failed
Profile                 Type          Last check       Checked
finland                 AmneziaWG     ✓ PASS           12m ago
germany                 AmneziaWG     ✓ PASS           12m ago
sweden                  AmneziaWG     × FAIL           12m ago

xeovo                420 profiles · 352 passed · 43 failed · 20 unchecked · 5 stale
Profile                 Type          Last check       Checked
finland-reality         VLESS         ✓ PASS           5m ago
france-reality          VLESS         × FAIL           5m ago
germany-reality         VLESS         ✓ PASS           4m ago
netherlands-reality     VLESS         ~ STALE          Yesterday
norway-reality          VLESS         ○ —              —
poland-reality          VLESS         ✓ PASS           4m ago
```

Remaining 414 rows omitted ONLY in this reference. Actual list displays every selected profile, no 10-row limit. Group by full parent logical path, virtual root key empty, display Ungrouped first, real group named Ungrouped distinguished (e.g. Ungrouped/), remaining groups sorted, all flat. Rows sorted by full logical name; basename inside group. Nested example: xeovo/asia, xeovo/europe, xeovo/europe/north as separate flat blocks. Show actual known local proxy type (VLESS, VMess, Trojan, Shadowsocks), WG/AWG/Composite; safe Proxy fallback without network/compilation; TSV kind stays unchanged. ICMP view labels Last check: ICMP endpoint reachability. Verbose includes UTC timestamp, duration, actual exit, safe reason, old verdict for stale and safe check context. On unavailable store display clearly unavailable, not UNCHECKED, and do not invent counts.

### 3.7 Summary reference

```text
VPN profiles · Summary
Group             Total     Pass     Fail    Unknown    Stale
Ungrouped             2        2        0          0        0
xeovo-awg             3        2        1          0        0
xeovo               420      352       43         20        5
─────────────────────────────────────────────────────────────
Total               425      356       44         20        5

Ungrouped         ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100.0%
xeovo-awg         ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  66.7%
xeovo             ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  83.8%
```

Each bar segmented Passed/Failed/Unchecked/Stale in order, widths proportional to group total; numeric percentage = passed/total. Unknown column means UNCHECKED only; unavailable store cannot produce a fake summary (fail explicitly). No individual rows. Plain summary retains data without cursor controls. Empty selection message: No profiles match the selected filters.

## 4. Data and persistence

Small structured result: logical name, existing kind, vpn/icmp, PASS/FAIL, UTC completion timestamp, duration_ms from monotonic clock, actual exit code, optional safe fixed failure category, digest of exact used snapshot, timeout_seconds, mode shared/isolated for VPN (null for ICMP), custom_url boolean for VPN (null for ICMP). No URL, hash of URL, endpoint, credential, config bytes, raw exception, log, response body or invented diagnosis persisted. Generic unknown if actual source cannot distinguish setup/runtime/HTTP/cleanup failure. Preserve existing meaningful security warnings, never hide critical egress/cleanup uncertainty behind generic FAIL; route through safe diagnostic path.

XDG_STATE_HOME/vpn-route/checks/<profile-dir-id>/results.sqlite3; fallback ~/.local/state for unset/nonabsolute as existing subscription contract. Same canonical directory SHA-256 algorithm as SubscriptionStore; not coupled to subscription lifetime. One SQLite table via stdlib, PK (profile_name, check_type), run_id, nullable result and metadata. Use constraints on check_type, outcome and coherent reset/result rows, parameterized SQL, PRAGMA user_version=1 (or equivalent explicit schema validation), reject unsupported/incompatible/corrupt state without destructive recovery. No ORM, WAL or extra lock layer unless measured need; short transactions, bounded busy wait, no network while transaction held. Private per-user owned dirs/files, modes 0700/0600 including journal/sidecars; validate path components, regular file, ownership, permissions and no symlink following for application-owned state; SQLite path API limitations must not be presented as protection against arbitrary same-UID mutation. Avoid unsafe chmod of preexisting foreign files. Reuse narrowly applicable secure path utilities, not full generic storage framework. Never run store as privileged helper.

After CLI/common validation, discover once, resolve complete target list; in saved mode commit one reset transaction assigning unique run_id (stdlib uuid4 adequate) to every selected key and clearing all previous fields. Other profiles and type untouched. Last-started means last committed reset, not wall-clock order. No transaction spans probe. For each completed profile, commit conditional UPDATE WHERE name AND type AND run_id before next check; zero rows superseded, not saved; no history/run registry. Save errors separately from network outcome, bounded warnings and honest final counts; no rollback to old results, no retry of uncertain effect; if commit outcome cannot be established report uncertainty. Initial failure aborts before networking with suggestion --no-save. Cancellation retains committed rows; current interrupted/unstarted selected rows remain null unless newer invocation owns them. Abrupt kill guarantees only committed state, no promise of network cleanup. Removed names hidden by catalog intersection, no auto-GC; state grows with distinct names, not repeated runs.

Read list in one consistent read-only snapshot (one batch query or bounded fixed query count; avoid SQL variable limit at 1000+). No create on read; missing DB means unchecked, unavailable/corrupt/incompatible means unavailable. Ordinary list can show catalog plus warning without fake statuses; result filters/summary fail explicitly, including TSV status filters. No auto-delete/recreate. State has no authority over run, status, subscription update or networking.

Freshness: reuse existing capture_profile/profile_digest without altering shared-session digest contract. Bind saved digest AND kind to actual immutable snapshot used for execution. VPN run captures manual selected member at existing selection point; expose/reuse that snapshot rather than independently reread. Managed catalog bytes remain frozen for entire check as today. For ICMP extract endpoints from same captured bytes, including direct composite dependencies, not separate live reads. Composite capture must preserve source dependency identity and actual execution binding. Do not capture all manual members upfront. If failure prevents verified capture, keep actual failure with null digest and show freshness unconfirmed (STALE with explanation), never current PASS. STALE derived at list from digest/kind mismatch or unconfirmable current snapshot, not stored verdict or time expiry. Changed/deleted/recreated profiles handled by existing logical identity + kind + bytes; identical content remains same configuration. No DNS, validation backend startup or subscription refresh. Hash only selected rows with actual results; one catalog, reuse local captures where compatible, no durable cache.

## 5. Implementation stages

### C04.0 — Baseline and contract definition
Verify branch/baseline, inspect code and relevant tests/engineering docs. Record exact baseline test IDs and results, synthetic timings for discovery/list/check on same workload and environment as candidate. Inspect run_user_application SIGINT inheritance, check_profile and _check_vpn single/group exceptions, run diagnostic flags, capture/digest and check_endpoints, safe log readers, subscription scope, package and completion dispatch. Establish owners and effect boundaries. Preserve unrelated changes and open native obligations.

### C04.1 — Structured check results
Separate actual outcome from display with minimal local changes to existing cycle and functions. Suggested small modules check_result.py, check_state.py, check_display.py, list_display.py (names optional; no interface hierarchy). CLI coordinates execution, persistence then presentation; renderer has no authority to launch or mutate state. Preserve existing single/group exit and cleanup behavior, except deliberate cancellation fix. Record actual snapshot metadata and timings; no fabricated reason. Tests for success, failure, runtime disconnect, cleanup, invalid config, composite and ICMP.

### C04.2 — Rich integration and packaging
Use locked nixpkgs Rich via Python withPackages for CLI only; package new modules immutably with existing layout. Root helper/envexec/manager protocols and privileged dependencies unchanged. Ensure source regression Python and Nix tests have dependency; adapt current CI setup minimally, no runtime pip download, no lock/backend update without justification. Lazy imports for legacy TSV, help/completion and ordinary run. Test installed package, help, module imports, plain and dashboard rendering, root boundary.

### C04.3 — Dashboard
Implement section 3.1–3.4 from existing sequential state. Use counts and bounded recent previews; no full catalog traversal every frame. Rich Live refresh with deterministic clock in fixtures; ensure coherent snapshots between render thread and main. Adapt width/height and resize, one frame remains after completion/interruption. Test rendering and real rootless PTY including cursor recovery.

### C04.4 — Compact plain output
Implement section 3.5 and format selection, one completed result line, one summary, color policies and Unicode fallback. No screen controls in noninteractive output. Keep error visibility and existing exit statuses. Validate stream destinations and fallback warning.

### C04.5 — Verbose and diagnostic output
--verbose and debug timing always plain. Retain existing approved diagnostics including endpoint/HTTP context and timing. For normal check only, suppress routine output at source or pass check-specific optional stdout/stderr routing through existing call path; preserve ordinary run inherited descriptors and signals. Prefer native curl/ping flags or bounded safe diagnostic capture when appropriate; no global fd redirection, general relay, raw native logs, new reader framework or PTY. Avoid PIPE deadlocks/unbounded memory, drain/close any local resources. Critical cleanup/egress warnings remain explicit even without verbose. Check actual child descriptor writes, large outputs, nonzero exits, startup failure, and nested shared/isolated path. Do not change runtime logging for dashboard convenience.

### C04.6 — Storage
Implement section 4 schema and safe read/reset/save, transactions, sidecar permissions, version checks, errors, offline read. Unit and real filesystem/process tests including missing/unreadable/corrupt DB, symlinks, no read mutation, schema mismatch and per-directory/user isolation.

### C04.7 — Reset, cancellation and concurrency
Integrate state before first network effect and each result after existing cleanup. --no-save completely bypasses state, including failure paths. Correct Ctrl+C during foreground diagnostic subprocess: existing run_user_application ignores parent SIGINT while child runs; check-specific cancellation must be observed explicitly, not inferred solely from numerical child code. Preserve ordinary run behavior; use existing context unwind and scoped ownership; no next probe, no false FAIL, no unrelated manager teardown. Define boundary: fully finalized result may commit before observing cancellation; if interrupted before definitive outcome do not record failure. Test between profiles, during setup, foreground curl/ping, cleanup and DB commit; SIGTERM controlled unwind, SIGKILL only committed records; no extra cleanup guarantees. Multi-process tests with barriers for overlapping/disjoint resets, reverse completion, old writer after newer reset, other kind untouched, partial cancellation, busy/error and superseded counts.

### C04.8 — Freshness
Implement section 4 exact snapshot binding for VPN/ICMP and composite; preserve existing shared digest format. Test forced changes between capture/execute/save, managed update/remove mid-group, manual edit before later member, dependency change, kind change, unavailable bytes, unchanged config and null digest. No extra network or compiler invocation in list.

### C04.9 — List presentation
Implement section 3.6 with Last check and Checked, correct labels for VPN vs ICMP, relative times and verbose safe context. Missing vs unavailable store distinct; no profile count limit. Read-only single catalog/snapshot. Safe local type extraction; do not parse provider names.

### C04.10 — Flat grouping
Use logical parent path (rpartition); virtual root empty key, display collision-safe Ungrouped; nested paths flat. Use existing target selection for exact vs group, support space/slash, arbitrary depth, same basename in different groups, manual/managed mixed. No independent discovery or source-specific grouping.

### C04.11 — Filters and summary
One selected set, status filters mutually exclusive, counts/group bars reflect filtered set. Summary reference section 3.7, no per-profile rows. ICMP independent. Unknown explicit selection errors, empty matches success. Test combinations with TSV and unavailable store; no fake stats.

### C04.12 — CLI and completion compatibility
Update help, help check/list, Bash/Zsh, __complete options/value candidates and selection. Existing check options, colors, run child argv, legacy TSV exact bytes/order/kind preserved. Help/completion/unfiltered TSV must not touch state or run network; no Rich load on these fast paths. Test option order, --group collision, reserved names, nested paths and shell completion scripts. Do not expand CLI beyond agreed options.

### C04.13 — Validation, docs and CI
Run rootless aggregate and existing Static/Regression/Distribution workflows; use locked Nix flake checks, package build/app/smoke as documented in [Nix and CI](../NIX_AND_CI.md) and [scripts](../../scripts/README.md). Preserve prior test coverage/IDs; explain any intentional assertion updates due to new output. Update applicable current CLI, diagnostics, architecture, security, configuration, capabilities, getting started, Nix/CI, decisions, README and CHANGELOG; avoid duplicated normative text. Extend sole product acceptance matrix with new criteria (existing product IDs retained; use next available product IDs and map C04 delivery criteria to them), leave historical evidence intact. Record implementation evidence in roadmap status/record; no claimed native PASS from fixtures. No PR/merge unless separately authorized.

## 6. Required verification

Deterministic Rich snapshots using controlled Console width/height, truecolor/no-color, fixed times/data. Test 160x40, 120x30, 80x24, 60x20, 40x12 plus live PTY resize and interrupt, Unicode fallback, zero/one/few/10/>10 rows, all pass/fail/mixed, interrupted, errors and no-save. Rootless real PTY subprocesses must exercise actual Live updates/foreground signal path, not merely mocked render function. Test actual child output and no terminal pollution; old run direct TTY/stdio/exit invariants. Provide actual implementation captures (Rich SVG/HTML, terminal snapshots or screenshot from synthetic fixture) named dashboard-single, dashboard-running, dashboard-compact, dashboard-completed, dashboard-interrupted, check-plain, list-grouped, list-summary, plus error/no-save evidence. Compare side-by-side to section 3; no hand-drawn substitute. Do not commit raw/private traces. User's independent visual acceptance required. Original chat UI pixel assets not available in repository; section 3 is the normative terminal transcription.

Performance: compare same baseline/candidate synthetic 1/10/100/420/1000+ profiles and mixed catalog/composite; measure redirected legacy TSV, filtered/table/summary list, discovery and check overhead with mocked network, many commits, render refresh. No invented latency threshold; quantify/explain significant regression and fix avoidable repeated discovery/reading/import/query work. No per-row DB connection, DNS, backend validation or full redraw scan. No persistent fingerprint cache absent evidence.

Security: synthetic credentials only, inspect DB and sidecars for accidental secrets, no raw backend log exposure; no privileged authority change. Test state permissions and unsafe path cases; confirm check no-save/no-network list effects with spies and real files. Preserve prior native acceptance gaps; actual routing, TTY/GUI, packet-level and security guarantees require separately authorized host. Final report exact tested SHA, command/exit, test counts/IDs, CI links, measured comparisons, visual artifacts, each criterion evidence and unresolved risks. No automatic acceptance.

## 7. Delivery acceptance criteria

These C04-E identifiers track delivery; product acceptance remains in the single matrix, not a second ongoing product matrix.

| ID | Required evidence |
| --- | --- |
| C04-E01 | Dashboard for any count; same component for single/group. |
| C04-E02 | Section 3 visual layout, order, accents, inherited foreground; actual captures. |
| C04-E03 | Progress segments/percent reflect completed/total, correct rounding. |
| C04-E04 | Counters invariant; current checking 0/1. |
| C04-E05 | At most ten visible per category, first waiting/last outcomes. |
| C04-E06 | Exact hidden counts and empty placeholders. |
| C04-E07 | Current profile and monotonic elapsed refresh while blocked. |
| C04-E08 | Width/height adaptation, resize, no overflow/scroll accumulation. |
| C04-E09 | Final compact render, accurate saved count and list hint. |
| C04-E10 | Interrupted render, terminal recovery on cancel/error. |
| C04-E11 | Auto/dashboard/plain, fallback, non-TTY and count-independent selection. |
| C04-E12 | Plain one line per completed profile, concise final summary. |
| C04-E13 | Verbose always plain; old safe diagnostics retained, no raw native logs. |
| C04-E14 | Child output cannot damage Live; bounded handling; no generic relay. |
| C04-E15 | Existing color/no-color and timing contracts, no cursor controls in plain. |
| C04-E16 | Private XDG state, canonical scope, safe paths/sidecars/schema. |
| C04-E17 | One current row per logical name/type, no run history; removed rows hidden. |
| C04-E18 | VPN and ICMP independent, context accurate and minimal. |
| C04-E19 | Validated atomic initial reset, other keys untouched; bad command no mutation. |
| C04-E20 | Commit each finalized result before next profile; no long DB transaction. |
| C04-E21 | Partial cancellation preserves committed results, unstarted null absent newer owner. |
| C04-E22 | Actual foreground SIGINT cancels without FAIL or next probe; exit 130; scoped cleanup, SIGTERM evidence. |
| C04-E23 | Real concurrent disjoint/overlap, latest committed reset wins, superseded not counted saved. |
| C04-E24 | Start failure before network, write failures separate from network verdict/exit, explicit --no-save zero DB effects. |
| C04-E25 | No credentials, full URL, raw config/diagnostics in persisted data; safe warnings. |
| C04-E26 | Exact used snapshot digest + kind VPN/ICMP/composite, stale on changes/unconfirmed. |
| C04-E27 | TTY list last check by default; unavailable not unchecked; no network. |
| C04-E28 | Grouped reference layout and Last check semantics; actual render. |
| C04-E29 | Root Ungrouped first; real same-name group distinguished. |
| C04-E30 | Arbitrary nested flat parent paths. |
| C04-E31 | Every selected profile exactly once; no artificial list cap. |
| C04-E32 | Exact/group selection including --group, all filters, combinations and errors. |
| C04-E33 | Summary table and proportional bars, filtered counts, no fake unavailable stats. |
| C04-E34 | Verbose safe context/UTC, stale original outcome and ICMP labels. |
| C04-E35 | Legacy TSV byte contract, filter TSV, conflicts, no unfiltered state dependency. |
| C04-E36 | List/help/completion offline, no state writes, help/completion fast paths. |
| C04-E37 | Locked Rich packaging and test env, no privilege dependency expansion. |
| C04-E38 | Baseline regressions, ordinary run argv/TTY/stdio/signals/exit, unchanged shared/isolated policy and lifecycle. |
| C04-E39 | Large catalog timing, deterministic visuals and actual PTY fixtures; evidence captures. |
| C04-E40 | Subject docs/product matrix updated, exact SHA CI, evidence and independent review handoff, honest native limits. |

## 8. Handoff and decision record

Owner approved: Rich and all previously agreed layout/CLI features; reset selected results at start and incremental commits; --no-save; verbose always plain; Last check; minimal safe check context; list --group. Architecture-review refinements incorporated: foreground cancellation, exact snapshot/kind binding, unavailable storage not unchecked, read-only catalog, no new process relay, terminal foreground, no use of persisted results in runtime. Implementation defaults chosen for simplicity: SQLite stdlib transaction mode, UUID run_id, latest committed reset wins, nonzero on actual storage failure (not supersession), stderr presentation, explicit TSV conflict rules and no automatic GC. Any material divergence from these product behaviors or visual references requires owner agreement. No implementation or tests executed as part of this planning document.
