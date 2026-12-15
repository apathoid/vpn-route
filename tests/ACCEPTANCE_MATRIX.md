# Acceptance matrix

Rootless regression verifies only observed code/fixture properties. Run native checks in an agreed VM/test host; record backend version, commands, expected/observed, exit status and cleanup for each. Never use real credentials in CI.

| ID | Contract | Verification |
|---|---|---|
| A01 | Discovery: nested profiles, duplicates, slash/space, profile kind, no provider-specific behavior | `test_cli`, `test_nested_profiles`, `test_amneziawg` |
| A02 | Endpoint pin, private runtime files, argv/env and no shell interpolation | `test_cli`, `test_amneziawg`, `test_session_tty` |
| A03 | Shared attachment lifecycle, idle timer, EOF, no control/status counted, stop active refused | `test_shared`, `test_status`, `test_session` |
| A04 | Isolated registration/status, cleanup intent, TTY/FIFO fixture | `test_status`, `test_session`, `test_session_tty` |
| A05 | Composite two connections, allowed union, endpoint collisions, manifest binding | `test_composite*`, `test_composite_manifest_binding` |
| A06 | Composite DNS/DoH, resolver symlink, route constraints, no plaintext fallback | `test_composite_doh`, `test_composite_dnsmasq_options`, `test_nss_dns_regression` |
| A07 | `check` URL/timeout/ICMP/groups/color/exit, help and completion | `test_check`, `test_completion`, `test_nested_profiles` |
| A08 | Locked Nix package/app/module and installed completion/help | `nix flake check --no-update-lock-file`; module evaluation check; actual system activation separate |
| A09 | Each standalone WG, AWG, supported sing-box protocol: actual tunnel/HTTPS/DNS/TTY, ordinary UID/no capabilities | Native test: isolated run and shared attach, real target URLs, inspect IDs/caps and route, exit status |
| A10 | Composite WG/AWG/proxy in both roles; split+default target routes and DNS, DoH valid/failed TLS | Native test: two distinct test endpoints, actual route and egress evidence; route selection on failure |
| A11 | Fail closed after transport failure; no IPv6/direct fallback; host scoped firewall/cleanup after stop, failure, daemon crash/reload | Native test VM with controlled failure injection, independent observer and before/after state |
| A12 | Real TTY, shell job control, GUI using intended network process; shared expiry and isolated cleanup | Native NixOS smoke; verify controlling terminal, process namespace, socket attachments and teardown |
| A13 | No private profile data in repository/store; installation requires explicit authorization | Review source tree, module/sudo package, check store inputs, synthetic fixtures only |
| A14 | Privileged input validation and no unauthorized host effects (including malformed/mutated files, symlinks, TOCTOU and config extensions) | Independent security review and native negative tests in VM; no real user data |

| A15 | Manual subscription add/list/remove, hidden URL input and stdin | Rootless CLI + private state fixtures; duplicate/failed add, ordinary URL path/query, short credentials, no partial registration |
| A16 | Bounded HTTPS fetch, certificate validation, UA, safe redirects | Local HTTP(S) fixtures: timeout/size/TLS/HTTP errors, no secret diagnostics |
| A17 | Plain and Base64 URI lists for VLESS/VMess/Trojan/Shadowsocks | Converter golden fixtures, absent/empty defaults, known unsupported vs unknown schemes and malformed handling; R24 plain/Base64 REALITY SpiderX import and atomic pqv rejection |
| A18 | Preserve REALITY, Vision, TLS/uTLS and supported transport semantics | Golden fixtures + actual pinned sing-box schema check, R24 equivalent outbound with/without SpiderX; nonempty pqv rejected; handshake A30 |
| A19 | Stable logical names for retained unambiguous identities | Reorder, rotation, endpoint replacement (new identity), slug collision, within-update removal/replacement/protocol change, legacy upgrade and ambiguous identity fixtures |
| A20 | Atomic publication of complete per-subscription state | Real filesystem/process interruption and concurrent reader fixtures |
| A21 | Last known good on failed sync, digest unchanged on no-op | HTTP/conversion/validation failure, unchanged metadata-only update |
| A22 | Serialized same-subscription writers, independent others, coherent readers | Real multi-process CLI add/add, update/update, update/remove, remove/add, independent writer and coherent reader/snapshot tests |
| A23 | Manual profile ownership and collisions, private per-user/profileDir state | Discovery/storage negative fixtures, manual bytes unchanged |
| A24 | Unified profile discovery, run/check/list and local completion | Existing CLI/completion regressions, conflict/corruption recovery, C02 v1 fixture, sensitive legacy explicit update/remove, reserved command escape |
| A25 | No interference with active shared/isolated sessions | Runtime lifecycle fixtures incl. managed shared/isolated update/remove/re-add, stop deleted idle session, helper/guardian failure, admission/restart/status, native Box.Start event/TUN/probe ordering; native A09–A12 separate |
| A26 | Same snapshot for digest and runtime, composite dependencies | Forced update races, same-subscription dependencies, missing references, pairings/roles |
| A27 | Untrusted input boundaries, safe secret handling and independent validated/use-bound proxy config | Rootless negative fixtures, exact safe diagnostics, QUIC UDP guard/forwarding/teardown, inline TLS schema and batch equivalence; independent native A14 checks; no full PASS from mocks |
| A28 | Manual update NAME and update --all; independent failures, offline discovery | CLI/HTTP fixtures, sequential all updates, aggregate exit code, no scheduler |
| A29 | Locked reproducible package, immutable dependency and no regressions | scripts/check.sh, nix flake check/build, installed smoke, CI evidence |
| A30 | Real subscription and VLESS + REALITY connectivity, shared/isolated/composite | Agreed native environment, actual egress/DNS/guard/cleanup; record backend versions and results |

| A31 | Check dashboard (retain sequential C04 contract; extend per C05), compact/plain/verbose, colors, resizing and terminal recovery (C04-E01–E15) | `test_check_dashboard`, `test_check`; actual Rich captures and PTY fixtures; visual review separate |
| A32 | Private scoped last-result storage, independent VPN/ICMP, atomic reset and per-profile commit (C04-E16–E20) | `test_check_state`, `test_check_dashboard` |
| A33 | Cancellation, overlapping runs, persistence errors and no-save isolation (C04-E21–E25) | `test_check_state`, `test_check_dashboard`; native cancellation separate |
| A34 | Exact checked snapshot and digest freshness (C04-E26) | `test_check_dashboard`, `test_check`, `test_subscriptions`; review all snapshot paths |
| A35 | Offline grouped list, status filters and summary, stale/unavailable distinction (C04-E27–E34) | `test_check_dashboard`; Rich captures and review |
| A36 | Legacy TSV, offline completion/help and selection compatibility (C04-E35–E36) | `test_check_dashboard`, `test_completion`, `test_cli` |
| A37 | Locked Rich packaging, native runtime regression preservation (C04-E37–E38) | Nix checks/build and regression CI; native obligations unchanged |
| A38 | Large-catalog timings, deterministic rendering, PTY and delivery evidence (C04-E39–E40) | `test_check_dashboard`; scripts/capture-check-ui.py and scripts/benchmark-check.py; exact-SHA CI and independent review |

Observed statuses and missing checks: [STATUS](../docs/roadmap/STATUS.md).

### C02R.3 targeted runtime fixtures

A03/A04/A05/A25: actual unprivileged manager/guardian/helper cancellation and readiness revocation while helper still alive, AF_UNIX attachment rejection and restart, existing manager reuse and socket identity, app exit preservation. A09/A11/A26: composite per-proxy native Box.Start predicate, delayed/missing events, TUN and process checks, stream drain, packaged native event fixture without TUN. A11/A14/A27: rootless protective cleanup success, DROP failure/WAN-down success, both fail, marker/forwarding/backend cleanup failures and preserved guard ordering. Native network/security/TTY activation remains UNVERIFIED; rootless fixtures are not packet-level proof.

### C02R.4 R25–R30 coverage

A17/A18: SIP002 native WebSocket/TLS plugin, canonical option order/defaults, recognized unsupported vs malformed/unknown, unchanged R24, plain/Base64 mixed imports and packaged standalone/composite native schema. A21: exact unsupported identity transition/ambiguity, all unsupported, native failure, last known good, no-op digest. A25–A26: managed/manual compilation, default/split/two proxy roles and preserved snapshot/manager regressions. A27: strict common/root plugin validation, TCP-only metadata, forbidden nested/executable/file/security/dial options, safe diagnostic fixtures. 452-entry synthetic workload with actual batch validation and atomic publication. No native TUN/packet/real-provider acceptance implied; optional real loopback plugin server not part of existing native harness.

### C02R.5 R31–R38 coverage

A17/A18: exact duplicate VLESS/Trojan WS path equivalence with one decoding, plus/Unicode/double encoding and conflict negatives; SIP002 source TLS host and single trailing separator, manual/root strict subset, native schema. A21/A25/A26: equivalent update maintains canonical bytes, identity, names and digest, shared admission and composite snapshot fixture; all-unsupported and identity-context errors preserve last good. A05/A06/A27: plugin default/split/two proxy DNS roles, DoH/no DNS role acceptance, compiler and independent root rejection before network effects, existing nonplugin endpoint semantics; extra transport credential public-name rejection, no raw diagnostics. A28/A29: existing native 452 URI workload now includes 74 duplicate WS paths, exact equivalent update with unchanged=419 and seven native batches per operation. Native real provider, privileged network and traffic interoperability remain separate.

### C02R.6 R39–R43 coverage

A03/A25: deterministic actual manager loop fixture with controlled selector batches Stop→Attach and Attach→Stop, both pending and immediate accept paths; existing active-stop refusal, idle expiry, handshake and status tests. Stop acknowledgement success/failure messages and safe shared startup reason. A05/A06/A26/A27: generalized payload network DNS matrix across VLESS/VMess/Trojan/SS, string/list/default/empty network, both roles, TCP endpoint with UDP payload and QUIC UDP endpoint with TCP payload; real compiler/common contract, independently captured root entrypoint with mocked networking and altered manifest. Existing WG/AWG and plugin DNS fixtures retained. A11/A12/A14/A27: reader startup failure, registered TUN, unstarted/finished/timeout/multiple readers, reader+interface failure, critical cleanup order and fixed diagnostics, rootless only. A18/A28/A29: actual packaged native schema network matrix and unchanged 452 URI workload/equivalent update. No claim of native packet, actual DNS or teardown guarantees based on these fixtures.

### C02R.7 R44–R49 coverage

A19/A20/A21: exact endpoint-aware identity, repeated labels across host/port/protocol, deterministic slug allocation/reordering/expansion/contraction/replacement, strict duplicate and supported/skipped rejection with safe indices; v1/v2 coherence, unchanged legacy fixture, lazy atomic upgrade/failure and effective counters. A22/A24/A27: legacy discovery/completion, corruption isolation/removal, sensitive label/slug and transient auth checks. A25/A26: legacy upgrade and group expansion retain digest, shared admission and composite reference; endpoint replacement cannot reassign old slug during update, active captured sessions survive. A18/A28/A29: native 454 URI workload with 85 old collision groups/348 entries, 421 unique identities, 33 unsupported, unchanged equivalent reordered update; real packaged schema and atomic store, mocked HTTP. Native connectivity and privileged security remain separate.

C02R.8 regression extensions (R50–R55): `test_session` exercises real rootless Bash child termination and mocked AWG link inventories; `test_check` verifies one catalog, group reuse and continuation, cleanup failure after context exit, ordinary run status, shared attachment disconnect and opt-in timing. Native performance, network cleanup and security acceptance require the existing VM/user-environment checks.

Additional C02R.8 fixtures cover stopped job control, independent jobs, termination signal failure, malformed/failed AWG recheck, partial initialization, the real CLI tunnel context using a synthetic guardian and FIFO, and group managed/composite snapshot consistency across subscription update and remove.

C02R.8 timing substage fixture verifies default silence, explicit standalone flag forwarding, fixed numeric teardown substage output and rejection of unrelated/native log lines. Composite and shared teardown ownership unchanged.

C02R.9 (R56–R59; A07/A25–A27/A29): `test_check` covers real FIFOs with/without writer, symlinks, directory, socket, device and missing file, bounded tail/offset, descriptor closure after open, query and read errors, fixed reasons/egress priority and timing filtering, actual check teardown context with FIFO diagnostic log (synthetic guardian, separate subprocess timeout), bounded WG/AWG startup log tails and neutral connectivity diagnostic for curl/launcher statuses. Existing group continuation, ordinary exit status, shared disconnect and managed group snapshot tests retained. Native acceptance remains separate.

### C04R.1 review remediation

A31: `test_check_rendering` asserts semantic marker colors, counter/preview ordering, exact hidden counts, monochrome and ASCII segments, all six terminal sizes and final outcomes; actual Rich SVG/text captures are separate visual evidence. A32–A33: `test_check_state` checks semantic invalidity and real SIGKILL rollback/committed transaction recovery; `test_check_dashboard` checks no-save import bypass, actual ICMP child cancellation, cancellation at commit, and PTY. A33/A34/A37: `test_shared` exercises actual flock wait, actual warm manager attachments, same digest/different kind, cold startup before tunnel, and existing startup cancellation; `test_check` exercises isolated guardian FIFO/child cleanup and repeated signals. A34: `test_check_dashboard` checks manual capture timing and composite ICMP dependency mutation; `test_subscriptions` asserts persisted kind/digest on managed update/removal. A35–A36: plain/table/TSV, type labels, STALE details, existing CLI/completion. A38: scripts/capture-check-ui.py and scripts/benchmark-check.py cover actual rendering and synthetic manual/managed/mixed/composite catalog workloads. Review E01–E26 remains separate delivery evidence; see STATUS. Native A09–A14/A30 obligations unchanged.

### C04R.2 review remediation

A31/A35: `test_c04r2.EncodingTests` uses real strict ASCII TextIOWrapper streams for long-name dashboard states, list and summary; distinct full nested paths, long counters and final status are verified. `EdgeTests.test_strict_ascii_live_tiny_final_persists_and_restores_cursor` uses an actual rootless PTY and production Live; native probe and selected persistence outcomes are fixtures. A32/A33: `test_check_state.test_legacy_read_only_then_atomic_upgrade_preserves_tokens` verifies v1 read-only compatibility, v2 atomic migration with original tokens and rejection of fabricated PASS/digest for unclassified rows. A33/A34/A36/A37: `test_c04r2.EdgeTests` covers parsed URL presence and invalid ICMP effect-free validation, bounded discovery/UTF-8/permission/disappearance, preserved names/collisions, symlink replacement, AWG classification, unchanged ordinary-run semantics, expected composite parse failures and unavailable dependencies, original standalone ICMP snapshot, registration publication/exit cancellation and foreign-entry isolation. A38: capture-check-ui.py adds verbose CLI diagnostics and long/tiny/ASCII/list/summary captures; compare against the remediation baseline with existing benchmark. See STATUS for exact revision and evidence; rootless and Nix tests do not establish native VPN acceptance.

### C04R.3 UX remediation

A31/A35/A36 (C04R3-E01–E23): `test_c04r3.CliAliasTests` checks equivalence of every short alias in argparse, clusters/value forms and invalid combinations, explicit URL/no-save effects, status/subscription dispatch, real run argv boundary (native effects stubbed), group/ICMP hint and alias-aware completion. Existing Bash completion test covers short/implicit run and values. `test_c04r3.RenderTests` checks actual Rich rendering with a strict ASCII encoder and terminal-like stream at nine sizes (30x8 through 320x60), one top row, horizontal padding and capped cell widths, stable compact counters, unified running/completed/interrupted previews, exact counts, no-save/errors/supersession, single/three/420 members, frozen elapsed and bounded actual finishes. Real PTY production Live resize paths 80→240→80, 120→320→40, 40→160 and 240→30 with varying heights, strict ASCII/monochrome, SIGINT/SIGTERM and completion verify cursor and final composition; native networking is not exercised by these UI fixtures. Existing rootless CLI/cancellation/snapshot and state tests remain required. Only explicitly changed presentation assertions are updated. A38 (C04R3-E24–E26): scope diff, existing CI, actual SVG/TXT captures and same-run synthetic comparison including interactive table/summary and wide/final dashboard renders; see STATUS for exact verified revisions. No native acceptance claimed.

### C04R.4 review remediation

A31/A34/A35/A37 (C04R4-E01–E15): `test_c04r4.CompilerTests` uses the actual composite compiler and production tunnel entry for invalid configs, with healthy WG and native networking stubbed. Test default types/name, malformed proxy JSON, invalid protocol/header shapes, deterministic parser/deep-copy recursion, continued group checks, captured FAIL fingerprint, no native launch, real SIGINT/SIGTERM at parser and unexpected error propagation. `test_c04r4.PresentationTests` covers exact-fit and wrapped full group headers from 40 to 320 columns, distinct long-name previews for every state with strict ASCII/Unicode, real TERM=dumb PTY CLI and actual terminal dimensions, unmodified TSV, Live warning/full persistence footer and cursor restoration, and one geometry calculation per refresh. A38 (E16–E18): existing optional benchmark, required production-renderer captures, exact-SHA workflow and test-ID evidence in STATUS. No native VPN acceptance claimed.

C04R.4 final composite DNS fix (C04R4-F01–F08, remaining E03): `test_c04r4.CompilerTests.test_invalid_dns_rule_via_group_continues` exercises list/dict/null/number/bool/unknown DNS roles through the production compiler and grouped VPN check. Requires 4/4 checked, 3 PASS, 1 FAIL, exit 1, exact captured failure fingerprint, no native launch for the invalid member, fixed safe diagnostic and no traceback. `test_dns_rule_via_compiler_reason_and_valid_policy` checks the exact compiler error, no compiled manifest on failure, unchanged valid policy and canonical resolver paths, and the same pure DNS contract loaded by the privileged validator (no privileged execution). `test_adjacent_composite_validation_shapes_group_continues` checks malformed routing/DNS nested structures and proxy metadata/transport/network/TLS/multiplex shapes. Existing cancellation and unexpected-error propagation tests remain required. Exact revision and CI evidence: STATUS. No presentation changes or new native acceptance claimed.

## C05 — Parallel VPN Checks (C05.0 partial)

Current evidence: [C05 implementation record](../docs/roadmap/C05_IMPLEMENTATION_RECORD.md) and [baseline IDs](../docs/roadmap/C05_BASELINE_TEST_IDS.txt). E01/E05 PARTIAL (source package evidence and targeted GC ordering only); E02–E04 and E06–E75 UNVERIFIED. No parallel runtime or native acceptance; unchanged sequential behavior is not E48 acceptance. Candidate CI and full suite must be verified separately.

These delivery criteria supplement A01–A38 and all C04 remediation coverage; see [C05 detailed plan](../docs/roadmap/C05_PARALLEL_VPN_CHECKS.md) for T01–T90/R01–R12 scenario definitions. All C05 criteria are initially UNVERIFIED; actual per-criterion status and exact evidence belong in STATUS. Do not infer native PASS from rootless tests or a planning CI run.

| ID | Contract | Required evidence (planned) |
|---|---|---|
| C05-E01 | Exact locked backend versions and native concurrency research, including startup/teardown and ownership; source vs native distinguished | C05.0 research record and locked package evidence |
| C05-E02 | Minimal process model selected on evidence; single-check contract, acyclic dependencies, no unnecessary layers | C05.0–2 design/diff and launch/IPC measurements |
| C05-E03 | Existing single-profile runtime and probe semantics reused, no alternative VPN path | T01–18; ordinary run/check regressions |
| C05-E04 | Profile-agnostic; no permanent service, provider rules or unjustified global serialization | Architecture/source review |
| C05-E05 | Existing privilege, DNS/routing, fail-closed and resource ownership maintained; GC and identity races handled | R01–03; security review; A11/A14 native obligations |
| C05-E06 | At most effective jobs active checks, including startup and teardown | T01–06 real child barriers |
| C05-E07 | Dynamic dispatch, no batch barrier; slow task does not stall other slots | T07–08 |
| C05-E08 | Each selected profile assigned at most once, no automatic retries | T04–09 and cancellation |
| C05-E09 | Slot released only on confirmed lifecycle completion and owned process release; unconfirmed closure halts admission | T17, R06 |
| C05-E10 | Expected profile failures do not interrupt remaining checks | T10–13 |
| C05-E11 | Unexpected exception/lost result/worker crash reported separately, no fabricated VPN outcome | T14–17, R04–06 |
| C05-E12 | Direct sequential path and single-profile status preserved; same check function | T01–02, existing C04 checks |
| C05-E13 | 420/1200 profile runs correct and bounded | T04–05 |
| C05-E14 | Result/target association and aggregate exit independent of arrival order | T09–12 |
| C05-E15 | One discovery per invocation, no worker rediscovery | T40–45 and instrumentation |
| C05-E16 | First SIGINT/SIGTERM stops dispatch; spawn/assignment race handled | T19–26 |
| C05-E17 | Cancellation via owned child and existing guardian/helper mechanisms | T21–25, R05 |
| C05-E18 | Repeated signals preserve protected cleanup/commit | T23, T29 |
| C05-E19 | Normal cancel reaps owned workers and releases owned IPC/resources | T19–33, R04/R11 |
| C05-E20 | Cancellation and cleanup do not interfere with other invocations, shared or ordinary run | T32–33, R01–03; native E47 |
| C05-E21 | Partial spawn, parent loss during blocking task and worker loss handled; no unowned continuing pool | T14–16, T31, R05 |
| C05-E22 | Unconfirmed runtime/egress cleanup explicit, no continued admission; critical notices survive cancellation | T17, R06/R11 |
| C05-E23 | Single atomic reset in parent before effects; reset failure aborts | T38 |
| C05-E24 | Per-result conditional commits as finalized outcomes arrive, no transaction across probes | T34/T37 |
| C05-E25 | Independent invocations and last-reset-wins on overlaps | T35–36 |
| C05-E26 | Cancellation retains complete accepted results, unchecked for unfinished; no fake FAIL or duplicates | T27–29, R04 |
| C05-E27 | No-save bypasses store/import/creation | T39 |
| C05-E28 | Managed initial snapshot retained across update/remove, no newly discovered work | T40–42 |
| C05-E29 | Exact used bytes and digest, manual capture at execution, composite reference semantics | T43–45 |
| C05-E30 | SQLite schema, v1/v2 semantics, VPN/ICMP separation and offline list preserved | T46–48 |
| C05-E31 | C04 visual style, left-aligned geometry and parallel checking layout retained | T49–54, production captures |
| C05-E32 | Multiple active rows, stable order, accurate per-task time and hidden count | T51–54 |
| C05-E33 | Accurate progress and active/waiting/outcome counters, no duplicate scheduling state | T55–57 |
| C05-E34 | Waiting and recent outcome previews correct for out-of-order completion | T55–57 |
| C05-E35 | Existing terminal width/height, ASCII/monochrome, TERM=dumb, resize and cursor restore | T64–68, real PTY |
| C05-E36 | Completed/Interrupted/Aborted final presentation honest and frozen; incomplete not 100% | T58–62/T72, R08 |
| C05-E37 | Bounded profile-associated diagnostic output, no blocking cleanup or secret exposure | T69–71, R11 |
| C05-E38 | Jobs aliases/forms/validation effect-free; shared scope enforced | T73–85 |
| C05-E39 | Existing CLI/exit/status/ordinary run semantics preserved | T81–85 and baseline suite |
| C05-E40 | Offline help and Bash/Zsh completion updated; actual installed worker path | T86–90, R09 |
| C05-E41 | Same-run baseline/candidate rootless comparisons across representative sizes/workloads | C05.7 benchmark artifacts |
| C05-E42 | Actual overlapping synthetic tasks; speedup measured, misses explained | T03–08 and C05.7 |
| C05-E43 | No material unexplained sequential/offline-list regression | C05.7 comparison |
| C05-E44 | CPU, memory, process count, startup, IPC, persistence, rendering and cleanup measurements | C05.7 artifact/method |
| C05-E45 | Native per-tunnel egress, DNS/route and fail-closed independence across supported modes | Authorized native only; UNVERIFIED until observed |
| C05-E46 | Native outcomes and remote peer/endpoint/credential limits, including coexistence with ordinary run | Authorized native only; UNVERIFIED until observed |
| C05-E47 | Native cancellation, GC, collision, scoped cleanup and concurrency do not affect unrelated sessions | Authorized native only; UNVERIFIED until observed |
| C05-E48 | Safe default decision backed by native results and separate user approval; retain 1 meanwhile | Native performance/acceptance; UNVERIFIED until approved |
| C05-E49 | All baseline/new regression, static and distribution checks on exact candidate SHA; installed execution | Exact CI/test ID evidence |
| C05-E50 | Current subject docs, roadmap/matrix/status, artifacts and limitations accurately updated | Review evidence; no unperformed PASS |
| C05-E51 | No upstream modification or local vopono patch | Package/source diff |
| C05-E52 | Comparative native lifecycle decision; minimal safe approach or explicit blocker | C05-A.0 decision record, actual native evidence for safe implementation |
| C05-E53 | Trustworthy startup and completion boundaries | Source plus authorized native transition evidence |
| C05-E54 | Only conflicting mutations serialized, not probe/application | Deterministic overlap and native timing |
| C05-E55 | Stable secure coordination across cooperating invocations/runtime paths | Real process fixtures and native coexistence |
| C05-E56 | Run/shared startup/idle/stop respect lifecycle; upgrade compatibility restriction | Manager/ordinary run fixtures, native coexistence, upgrade procedure |
| C05-E57 | GC and lifecycle do not conflict | Retain seven GC fixtures, deterministic and native interleavings |
| C05-E58 | Lock owner loss cannot authorize unsafe transition | Fault injection and native evidence |
| C05-E59 | Autonomous teardown cannot harm another session | Authorized guardian/helper/client failure and overlap |
| C05-E60 | Unconfirmed lifecycle stops conflicting admission across cooperating processes | Failure injection, native evidence, fixed diagnostic |
| C05-E61 | Forced namespace collision/reuse cannot attach to foreign session | Rootless and authorized native collision |
| C05-E62 | Destructive cleanup requires current verified ownership and independent root authority | Source/security review and native negative cases |
| C05-E63 | Proven WG/AWG session conflict cannot disrupt active application | Controlled remote peer and run/check tests |
| C05-E64 | Check conflicts handled safely and cancellably; independent available slots continue without resource scheduler | Real worker contention tests, measured impact |
| C05-E65 | Composite captured dependencies participate in proven incompatibility handling | Snapshot fixtures and native standalone/composite conflict |
| C05-E66 | Unexecuted/unknown infrastructure outcome unchecked; confirmed C04 observations preserved in both job modes | Classification, exit, reset, store and UI regressions |
| C05-E67 | Detectable foreign/external conflicts handled without destructive actions; no claim of external serialization | Native negative cases and documented boundary |
| C05-E68 | Native client capacity handled explicitly, bounded admission, no fake FAIL or hidden retry | Native saturation and rootless executor fixtures |
| C05-E69 | Actual independent egress/DNS/IPv6 and fail-closed under concurrency | Authorized independent packet observation |
| C05-E70 | Supported native crash/abort scenarios preserve other sessions and security | Authorized failure matrix; exact catastrophic limits documented |
| C05-E71 | Unambiguous multiple target selection; historical paths, dedup and completion preserved | CLI/selection/completion fixtures |
| C05-E72 | C05-A.3 Safety Gate before exposing parallel VPN; no source/mock-only native PASS | Decision and exact implementation native acceptance record |
| C05-E73 | Sequential lifecycle overhead and actual parallel gain measured separately | Repeated baseline/candidate benchmark |
| C05-E74 | Scope and old-version/foreign/multi-UID limitations explicit | Subject docs and supported-scope evidence |
| C05-E75 | No persistent registry/recovery engine/resource scheduler/continual backend observation, unjustified privileges or layers | Architecture and diff review; hard stop if required |

E51–E75 refine the original C05 contracts under the [authorized continuation](../docs/roadmap/C05_PARALLEL_VPN_CHECKS.md). All are UNVERIFIED at planning; a decision to stop establishes honest blocker evidence, not acceptance of parallel VPN. Native criteria require actual authorized experiments, not rootless substitutes. Reuse existing tests where they establish multiple criteria.

## C05-R1 — review remediation and reproducible native testbench

Evidence remains separate in STATUS and C05 implementation record. Native observations are not established by rootless CI.

| ID | Contract |
|---|---|
| C05R1-E01 | 372 baseline test IDs retained |
| C05R1-E02 | Production explicit-target flow |
| C05R1-E03 | Dedup and first-selection order |
| C05R1-E04 | Reset/persistence/supersession |
| C05R1-E05 | Cancellation/no-save |
| C05R1-E06 | Plain/dashboard |
| C05R1-E07 | Historical grammar |
| C05R1-E08 | Group completion |
| C05R1-E09 | Bash completion |
| C05R1-E10 | Zsh completion |
| C05R1-E11 | C06 guest reuse |
| C05R1-E12 | native-c05 target |
| C05R1-E13 | VM-only harness |
| C05R1-E14 | Synthetic credentials only |
| C05R1-E15 | Real installed runtime/daemon |
| C05R1-E16 | Actual versions |
| C05R1-E17 | Guardian lifecycle |
| C05R1-E18 | Client exit vs teardown |
| C05R1-E19 | Explicit lifecycle |
| C05R1-E20 | Guard/helper integration |
| C05R1-E21 | Lifecycle boundaries or explicit unknowns |
| C05R1-E22 | Concurrency or justified stop |
| C05R1-E23 | Failure cases or blocker |
| C05R1-E24 | Independent egress |
| C05R1-E25 | Comparative decision |
| C05R1-E26 | No prohibited production infrastructure |
| C05R1-E27 | No parallel VPN admission |
| C05R1-E28 | Runnable instructions |
| C05R1-E29 | Exact-HEAD CI |
| C05R1-E30 | Consolidated status |
