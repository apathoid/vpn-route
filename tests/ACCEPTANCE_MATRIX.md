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

| A31 | Sequential check dashboard, compact/plain/verbose, colors, resizing and terminal recovery (C04-E01–E15) | `test_check_dashboard`, `test_check`; actual Rich captures and PTY fixtures; visual review separate |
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

## C06 — Domain-based Composite VPN Routing (planned; all UNVERIFIED)

Scope and investigation gate: [C06 plan](../docs/roadmap/C06_DOMAIN_BASED_COMPOSITE_ROUTING.md). The following are the sole C06 criteria. Native procedures N06-01–08 are in [native acceptance](../docs/roadmap/NATIVE_ACCEPTANCE.md). E56 is not a waiver for missing critical native evidence; C06.0 approval precedes production implementation. Prior criteria remain applicable. E24/E25 require explicit approved supported cases and fail-safe unsupported behavior, not an unrestricted DNS engine.

| ID | Contract | Required evidence |
|---|---|---|
| C06-E01 | Static-only profiles retain behavior and no extra runtime | Regression + native comparison |
| C06-E02 | Domain-only rule accepted; empty static routes safe | Compiler/root/setup fixtures |
| C06-E03 | Mixed static/domain rule accepted | Compiler/root fixtures |
| C06-E04 | Empty split policy rejected | Contract tests |
| C06-E05 | Invalid domain types, syntax, label/name limits rejected | Contract tests |
| C06-E06 | Canonical normalization/dedup/order and bounds | Contract tests |
| C06-E07 | Exact or label-boundary descendant matching | DNS fixtures |
| C06-E08 | Independent strict root manifest validation before effects | Crafted manifest tests |
| C06-E09 | Declarative change affects existing digest; learned state does not | Snapshot tests |
| C06-E10 | DNS policy remains independent of destination classification | Compiler + native DNS path |
| C06-E11 | First matching DNS response permits immediate correct path | Native packet test without artificial delay |
| C06-E12 | All relevant reachable A records classified; unrelated records excluded | DNS fixtures + native |
| C06-E13 | Changed DNS IP learned without restart | Synthetic upstream + native |
| C06-E14 | TTL expiration does not remove split classification | Native packet test |
| C06-E15 | Repeated registration idempotent and no redundant kernel update | Fault/operation fixtures |
| C06-E16 | Concurrent registrations serialized, bounded, no lost update | Concurrency tests |
| C06-E17 | Shared IP split wins after classification; old flows may break but never wrong-path | Native packet test |
| C06-E18 | Static CIDR policy preserved including effective precedence | Regression + native |
| C06-E19 | Unclassified IP uses existing default policy, subject to protected rules | Native packet test |
| C06-E20 | Correct source IP and interface for both roles | Native packet test |
| C06-E21 | Response publication only after confirmed policy application | Delayed/failed update injection + native |
| C06-E22 | Cache hit cannot acknowledge incomplete classification | DNS/state fault tests |
| C06-E23 | CNAME with relevant A in same response classified | Synthetic DNS |
| C06-E24 | Multi-level CNAME and separate target queries follow approved bounded contract or safe rejection | Synthetic DNS + browser |
| C06-E25 | HTTPS/SVCB hints and targets follow approved bounded contract or safe rejection | Synthetic DNS + browser |
| C06-E26 | UDP DNS semantics preserved | Native + fixture |
| C06-E27 | TCP DNS/framing/truncation/EDNS preserved | Native + fixture |
| C06-E28 | NXDOMAIN/NODATA/SERVFAIL/timeout do not publish spurious destinations | DNS fixtures |
| C06-E29 | Malformed DNS/unrelated additional records cannot induce unauthorized kernel changes | Negative fixtures |
| C06-E30 | Internal resolver and DoH listeners cannot bypass required classification in defined network threat model | Native UDP/TCP negative tests |
| C06-E31 | VPN endpoints cannot be captured by learned routes | Negative + native |
| C06-E32 | DNS upstream pinning retained; same-role no-op, conflicting role rejected | Negative + native |
| C06-E33 | Learned IP checked against actual applied split capability/AllowedIPs | WG/AWG native + validation |
| C06-E34 | Route failure/partial update never causes wrong-tunnel fallback or false ack | Fault injection + native |
| C06-E35 | Split tunnel failure never falls back to default | Native packet observer |
| C06-E36 | Default tunnel failure never falls back to split | Native packet observer |
| C06-E37 | Failed/delayed guard publication never yields successful unclassified matching address | Fault injection + native |
| C06-E38 | Capacity exhaustion preserves existing protection and fails new classification safely | Capacity/fault tests |
| C06-E39 | No expanded sudo authority | Source/package review + actual authority |
| C06-E40 | Classification channel scoped, bounded, no arbitrary privileged authority; actual privileges verified | Negative tests + native UID/caps |
| C06-E41 | IPv6/direct egress protection preserved, including loopback/proxy DNAT paths | Native packet observer |
| C06-E42 | Diagnostics do not expose credentials or DNS history | Regression + review |
| C06-E43 | Shared attachments reuse namespace-scoped learned state | Lifecycle + native |
| C06-E44 | Isolated namespaces have independent state | Lifecycle + native |
| C06-E45 | Parallel checks independent only on approved C05 native concurrency contract; otherwise UNVERIFIED | Native C05 integration when available |
| C06-E46 | Required component death/hung update follows existing failure lifecycle | Fault + native |
| C06-E47 | Egress closed before learned protection removed; scoped cleanup | Fault + native resource inventory |
| C06-E48 | No persistent/global learned routes or cache | Lifecycle + review |
| C06-E49 | No-domain profiles have no additional components or kernel path | Regression + measurement |
| C06-E50 | All nine backend pairings contract-compatible; each backend in both roles native tested, untested combinations marked | Contract + real VPN |
| C06-E51 | All baseline regression IDs retained and pass | Exact candidate comparison |
| C06-E52 | New contract, fault and integration fixtures pass | Regression |
| C06-E53 | Existing Static/Regression/Distribution checks succeed on exact candidate | CI |
| C06-E54 | Representative comparative performance, limits and complexity documented | Benchmark |
| C06-E55 | Subject docs/examples match implemented contract and limitations | Review |
| C06-E56 | C06.0 decision approved, native evidence explicitly PASS/FAIL/PARTIAL/UNVERIFIED; critical native guarantees required before acceptance | Independent review + native procedures |

## C06.0R.1 — Minimal Architecture Validation (research only)

These criteria supplement C06, not replace production/native acceptance. See [research evidence](../docs/roadmap/C06_ARCHITECTURE_CHECKPOINT.md). PASS for checkpoint documentation or architecture ownership does not approve production work. Candidate CI evidence is exact-SHA only.

| ID | Contract | Status | Evidence / limitation |
|---|---|---|---|
| C06R1-E01 | Confirm revision and baseline | PASS | GitHub exact branch and workflow logs |
| C06R1-E02 | Retain 357 baseline test IDs | PASS | Compared three baseline logs; final commit CI pending |
| C06R1-E03 | Address review P1.1–P1.6 and P2.1–P2.6 | PARTIAL | Evidence and remaining blockers mapped |
| C06R1-E04 | Inspect exact dnsdist 2.0.10 APIs | PASS | Pinned upstream tag and Nix source inspected |
| C06R1-E05 | Positive registration ACK | UNVERIFIED | Probe requires binary |
| C06R1-E06 | NACK, timeout, EOF and callback failure | UNVERIFIED | Source timeout/exception behavior; probe not run |
| C06R1-E07 | Correlation, duplicate and late ACK | UNVERIFIED | Native holder contract and test proposal |
| C06R1-E08 | UDP/TCP and concurrent requests | UNVERIFIED | Probe not run |
| C06R1-E09 | Justify frontend selection or rejection | PARTIAL | Native-only rejected; dnsdist candidate unverified |
| C06R1-E10 | Reproducible DNS experiments | PARTIAL | 12 wire fixtures PASS; dnsdist harness unexecuted |
| C06R1-E11 | Minimal DNS classification contract | PARTIAL | Conservative scope proposed; practical utility unverified |
| C06R1-E12 | A, multi-A and complete CNAME chains | PARTIAL | Wire fixtures PASS; classification not implemented |
| C06R1-E13 | Separate alias query and cached target | PARTIAL | Counterexample fixture; real client behavior unverified |
| C06R1-E14 | HTTPS/SVCB and ipv4hint | PARTIAL | Wire fixtures/RFC; browser unverified |
| C06R1-E15 | Browser compatibility limits | PARTIAL | Explicit limitations; no Firefox |
| C06R1-E16 | Compare /32 and PBR actual packet path | UNVERIFIED | Approved VM required |
| C06R1-E17 | Correct source IP | UNVERIFIED | Approved VM required |
| C06R1-E18 | No wrong-tunnel fallback | UNVERIFIED | Approved VM required |
| C06R1-E19 | Existing connection behavior | UNVERIFIED | Approved VM required |
| C06R1-E20 | Minimal privilege model | PARTIAL | Provisional socket-identity contract |
| C06R1-E21 | Actual dnsmasq privileges | UNVERIFIED | Source only; target unavailable |
| C06R1-E22 | Internal listener protection UDP/TCP | UNVERIFIED | Approved VM required |
| C06R1-E23 | Bounded registration contract | PARTIAL | Data-only design; actual IPC unverified |
| C06R1-E24 | Single dynamic policy owner | PASS | Existing runtime is only proposed policy owner |
| C06R1-E25 | Partial/ambiguous update failure | UNVERIFIED | Contract clarified, no actual fault test |
| C06R1-E26 | Idempotency and lost ACK | UNVERIFIED | Contract clarified, no actual test |
| C06R1-E27 | Inherited cleanup risk | PARTIAL | Source-confirmed WAN fallback; native proof absent |
| C06R1-E28 | sing-box DNAT compatibility | PARTIAL | Pinned source path; actual packets unverified |
| C06R1-E29 | Minimal integrated proof of concept | UNVERIFIED | Prerequisites blocked |
| C06R1-E30 | Packet path immediately after DNS response | UNVERIFIED | Approved VM required |
| C06R1-E31 | Justify resource bounds | UNVERIFIED | Limits hypotheses |
| C06R1-E32 | Performance evaluation | UNVERIFIED | No feasible binary/native benchmark |
| C06R1-E33 | Minimal architecture and dependencies | PARTIAL | Alternatives compared, no final decision |
| C06R1-E34 | No unauthorized production changes | PASS | Only research/docs/matrix; verify final diff |
| C06R1-E35 | All CI on checked HEAD | PASS | R1 exact SHA 5ad8c2a5f7c69e9d4f28d6b402abebac7fb9e152; Static 48585221023, Regression 48585220862, Distribution 48585221206 SUCCESS |
| C06R1-E36 | Update checkpoint and identify blockers | PASS | Documentation submitted; architecture approval BLOCKED |

## C06.0R.2 — DNS frontend feasibility proof (research only)

R1 acceptance above is historical; R2 supplements it, not production/native acceptance. Evidence and limits in [checkpoint](../docs/roadmap/C06_ARCHITECTURE_CHECKPOINT.md). PASS for recording a blocker is not architecture approval.

| ID | Contract | Status | Evidence / limitation |
|---|---|---|---|
| C06R2-E01 | Baseline, scope and CI | PASS | Exact R1 CI 3/3 and 357 IDs verified |
| C06R2-E02 | NetworkListener lifetime | PARTIAL | Global ownership and GC scenario; actual GC unverified |
| C06R2-E03 | IPC send and callback errors | PARTIAL | Checked send, safe resume, events; native run absent |
| C06R2-E04 | Negative assertions and liveness | PARTIAL | Rootless harness self-test PASS; frontend fault run absent |
| C06R2-E05 | Safe fallback before suspend | PARTIAL | Source-reviewed setContent + native rcode; native timeout unverified |
| C06R2-E06 | ACK restores original response | PARTIAL | User run at exact R2: five positive UDP scenarios PASS; wide UDP FAIL, TCP unverified |
| C06R2-E07 | NACK, timeout and failures do not publish success | UNVERIFIED | Fault scenarios prepared, not run on frontend |
| C06R2-E08 | Correlation distinct requests and IPv4 batches | UNVERIFIED | Synthetic registrar self-test; held-object behavior untested |
| C06R2-E09 | Late, duplicate and malformed ACK | UNVERIFIED | Scenarios prepared |
| C06R2-E10 | Timeout contract | PARTIAL | Native expiry chosen, no strict wall-clock claim; runtime unverified |
| C06R2-E11 | DNS semantics preserved on restore | FAIL | wide UDP flags/RCODE comparison failed after ACK; exact flags not captured |
| C06R2-E12 | UDP/TCP and concurrent requests | UNVERIFIED | Direct synthetic server tested only |
| C06R2-E13 | Exact native parsing APIs | PASS | Pinned source, Lua package definition, compressed CNAME fixture |
| C06R2-E14 | Minimal classification mechanism | PARTIAL | A overlay candidate; compressed CNAME decoder gap |
| C06R2-E15 | Registration trust boundary | PARTIAL | Private path and foreign-path scenario; no UID isolation proof |
| C06R2-E16 | Useful DNS and browser scope | PARTIAL | 13 wire fixtures; Firefox unavailable |
| C06R2-E17 | Resource bounds and full cost | PARTIAL | Native limits investigated; holder bound and performance unverified |
| C06R2-E18 | Reproducible probe or exact blocker | PASS | Rootless self-test PASS; full run exit 1 binary unavailable |
| C06R2-E19 | Preserve baseline tests, production and CI | PASS | Exact R2 2c9a02d6247f89e0536e817de78bb1c35e0cdc18: Static 48592583166, Regression 48592583182, Distribution 48592583286 SUCCESS; 357 identical baseline IDs |
| C06R2-E20 | Frontend decision or concrete blocker | PASS | BLOCKED; exact binary and parser issue recorded |

## C06 native multi-VPN and domain routing — L0–L8 (active)

Previous C06, N06 and C06R1/R2 criteria remain historical evidence. Prior lightweight C06L-E01–E20 proposal is preserved in [historical matrix](https://github.com/apathoid/vpn-route/blob/1b552f665299833e2b9181e407e28cfcb2a85901/tests/ACCEPTANCE_MATRIX.md). Current C06L-E01–E65 are not claims of native PASS. See [plan](../docs/roadmap/C06_LIGHTWEIGHT_ROUTING.md), [checkpoint](../docs/roadmap/C06_ARCHITECTURE_CHECKPOINT.md) and [native procedures](../docs/roadmap/NATIVE_ACCEPTANCE.md). E30 is mandatory; no NOT APPLICABLE without changing the user-authorized scope. All initially UNVERIFIED pending evidence on current implementation.

| ID | Contract | Status |
|---|---|---|
| C06L-E01 | Baseline, versions and CI verified | UNVERIFIED |
| C06L-E02 | Native feasibility checkpoint completed | PASS — architecture only; exact 165be7f3, Native VM 49629953430; [checkpoint](../docs/roadmap/C06_ARCHITECTURE_CHECKPOINT.md) |
| C06L-E03 | Generalized N VPN connection model | UNVERIFIED |
| C06L-E04 | Host is not a fake VPN backend | UNVERIFIED |
| C06L-E05 | Existing composite profiles remain compatible | UNVERIFIED |
| C06L-E06 | Legacy connection label does not collide with Host | UNVERIFIED |
| C06L-E07 | Compiler and independent root validation agree | UNVERIFIED |
| C06L-E08 | Explicit module responsibilities | UNVERIFIED |
| C06L-E09 | Backend-first and profile-agnostic preserved | UNVERIFIED |
| C06L-E10 | No new DNS engines, daemons or registries | UNVERIFIED |
| C06L-E11 | No expanded sudo permissions | UNVERIFIED |
| C06L-E12 | No dependency on incomplete C05 | UNVERIFIED |
| C06L-E13 | Native default route works | UNVERIFIED |
| C06L-E14 | Multiple static VPN directions work | UNVERIFIED |
| C06L-E15 | Multiple VPNs of the same backend kind | UNVERIFIED |
| C06L-E16 | Mixed backend combinations | UNVERIFIED |
| C06L-E17 | Endpoint pinning preserved | UNVERIFIED |
| C06L-E18 | Static CIDR conflicts rejected | UNVERIFIED |
| C06L-E19 | AllowedIPs checked for each VPN | UNVERIFIED |
| C06L-E20 | Connected network conflicts validated | UNVERIFIED |
| C06L-E21 | Backend resource identities unique | UNVERIFIED |
| C06L-E22 | Route failure cannot fall back | UNVERIFIED |
| C06L-E23 | Legacy static-only policy has no unnecessary PBR | UNVERIFIED |
| C06L-E24 | Static Direct works | UNVERIFIED |
| C06L-E25 | Verified native WAN/NAT infrastructure reused | UNVERIFIED |
| C06L-E26 | Scoped host forwarding boundary agreed | PASS — explicit user agreement 2026-12-15; [decision](../docs/DECISIONS.md); implementation not accepted |
| C06L-E27 | No implicit host-local access | UNVERIFIED |
| C06L-E28 | No global host policy modification | UNVERIFIED |
| C06L-E29 | No automatic Direct fallback | UNVERIFIED |
| C06L-E30 | Dynamic Direct for public domains without manual CIDRs | UNVERIFIED |
| C06L-E31 | Dynamic Direct permissions only on explicit use | UNVERIFIED |
| C06L-E32 | VPN/Direct shared-IP semantics defined and tested | UNVERIFIED |
| C06L-E33 | Direct route failure cannot fall back | UNVERIFIED |
| C06L-E34 | Domain names normalized and validated | UNVERIFIED |
| C06L-E35 | Native suffix matching correct | UNVERIFIED |
| C06L-E36 | Domain suffix conflicts unambiguous | UNVERIFIED |
| C06L-E37 | dnsmasq populates relevant nftsets | UNVERIFIED |
| C06L-E38 | Dynamic PBR selects VPN for TCP | UNVERIFIED |
| C06L-E39 | Dynamic PBR selects VPN for UDP | UNVERIFIED |
| C06L-E40 | Multi-A records handled | UNVERIFIED |
| C06L-E41 | UDP/TCP DNS and cache tested | UNVERIFIED |
| C06L-E42 | Deterministic direction priority | UNVERIFIED |
| C06L-E43 | Shared-IP semantics documented | UNVERIFIED |
| C06L-E44 | DNS independent of application routing | UNVERIFIED |
| C06L-E45 | DNS upstream checked for every VPN | UNVERIFIED |
| C06L-E46 | DNS-derived addresses cannot override protected policy | UNVERIFIED |
| C06L-E47 | Cache, capacity, CNAME and HTTPS/SVCB limits recorded | UNVERIFIED |
| C06L-E48 | Actual egress interface verified | UNVERIFIED |
| C06L-E49 | Scoped SNAT corrects source address | UNVERIFIED |
| C06L-E50 | Incompatible source address blocked | UNVERIFIED |
| C06L-E51 | PBR route failure cannot fall back | UNVERIFIED |
| C06L-E52 | Active connections safe under classification change | UNVERIFIED |
| C06L-E53 | Proxy DNAT cannot bypass effective policy | UNVERIFIED |
| C06L-E54 | Multiple sing-box processes safe | UNVERIFIED |
| C06L-E55 | Backend transport not misclassified | UNVERIFIED |
| C06L-E56 | No IPv6 leak | UNVERIFIED |
| C06L-E57 | DNS privileges and application privilege drop verified | UNVERIFIED |
| C06L-E58 | Partial startup cannot admit applications | UNVERIFIED |
| C06L-E59 | Runtime failure retains guard or safely tears down | UNVERIFIED |
| C06L-E60 | Cleanup scoped to session resources | UNVERIFIED |
| C06L-E61 | Native WG/AWG/sing-box acceptance | UNVERIFIED |
| C06L-E62 | Native N VPN + Host scenario | UNVERIFIED |
| C06L-E63 | Browser scenario and performance | UNVERIFIED |
| C06L-E64 | Baseline IDs preserved and CI successful | UNVERIFIED |
| C06L-E65 | Documentation matches implemented contract | UNVERIFIED |
