# STATUS — C02R.9 diagnostic robustness / historical evidence

## C02R.9 — Diagnostic Robustness & Final Runtime Acceptance (2026-12-06)

Baseline `cf8d6e11616eae32e914281f6c38cd2905f439ff`; branch `feature/proxy-subscriptions`; scope R56–R59. R56: one descriptor-based bounded regular-file reader for fixed reasons, teardown timings and existing WG/AWG startup log tails; FIFO/symlink/nonregular files skipped, offsets and allowlists retained. R57: neutral connectivity failure message, unchanged application/runtime exit semantics. R58: document captured group catalog and non-cancellation after subscription removal. R59: real nonregular filesystem fixtures, subprocess timeout protecting the FIFO regression (including actual check teardown with a synthetic guardian), descriptor error paths, offset/tail/filter coverage and launcher-status diagnostics. Final CI evidence pending; previous 263/263 checkpoint is historical, not verification of the later teardown instrumentation. Native AWG timing, specific native cleanup cause and privileged network/security acceptance remain UNVERIFIED.

## C02R.8 — Runtime Teardown Performance & Check Diagnostics (2026-12-06)

Baseline `3a8d942ddf02620bc440815d3815571ffd1122a3`; branch `feature/proxy-subscriptions`. Scope R50–R55. Implementation: active Bash jobspec termination, idempotent AWG link cleanup, per-invocation catalog reuse, monotonic stage timings, and diagnostic runtime outcome independent of application status. Added rootless process, interface and check fixtures. Local reproduction: completed Bash job appeared in `jobs -p` but not active jobs; stopped child without job control appeared running. Isolated function microbenchmarks showed normal exit without the three-second wait and stopped/TERM-ignoring children retained the grace. Rootless before/after microbenchmark (three independent sleep children per implementation): baseline 3.093–3.105 s, active-job implementation 0.004–0.107 s. Stopped job with job control enabled also terminated in 0.106 s. Single C-locale job-table snapshot avoids a transition between separate running/stopped lists. Initial regression CI job 146026531968 (run 47632024439) passed at `5a93364f49bbfb2e759283ca974ebf4f63f75331`; the expanded regression CI job 146028125047 (run 47632528176) passed 263/263 at `f159cf140a6491a3e51c00530254138f0d734657`. Added opt-in standalone teardown substage timings via a fixed internal diagnostic flag and allowlisted log replay. Final regression/Nix/package evidence pending for this timing extension. The specific user AWG cleanup cause, real tunnel timings, and native routing/security acceptance remain UNVERIFIED. Previous PASS evidence below is historical.

## C02R.7 — Endpoint-aware Profile Identity (2026-12-05)

Baseline `1c655f6dc42f519f7f0b88f466eb5806377bb606`; branch `feature/proxy-subscriptions`. Scope R44–R49. User-reported real feed: 454 URI, 421 individually supported, 33 Hysteria2, 158 old identities, 85 duplicate label/protocol groups with 348 entries (all distinct endpoints within each group). This is user-reported conversion/identity diagnosis, not native validation/publication of real credentials.

| Scope | Implementation/evidence |
|---|---|
| R44 | FIXED: exact labeled (label, protocol, source server, string port), unlabeled (protocol, source server, string port). No resolution or secret/transport discriminator. Residual duplicates fatal, even identical outbounds. |
| R45 | FIXED: state version 2 publication, strict v1/v2 structural validation, effective_identity from validated stored entries. Read-only v1 unchanged; successful sync atomically upgrades; failed update preserves original version and profiles. Counters compare effective identities. Legacy fixture c02-v1.json unchanged. Old versions cannot read v2, no automatic downgrade/backups. |
| R46 | FIXED: same slug base and hash suffix/reservation algorithm; retain exact effective identity names, endpoint replacement added+removed, no reuse of removed slug within current transaction. Public label/host and final slug checks preserved. Digest and composite/runtime ownership unchanged. |
| R47 | FIXED: parsed unsupported identities share endpoint-aware contract; old effective identity transition protected, distinct new unsupported endpoints can be skipped, conflicts fatal. Fully unsupported protocols unchanged. |
| R48 | FIXED: supported duplicate identical/different outbound diagnostics and parsed skipped conflicts contain original indices, known protocol and fixed reason; no raw identity or secrets. |
| R49 | VERIFIED regression/native schema at verification checkpoint; 454 URI synthetic distribution, 421 imported/33 skipped, reordered/equivalent update unchanged=421, exact retained mapping. |

### Observed evidence

- Initial implementation `5c9d08b41d47e299294742fd477dfc144d4d5f90`, CI 47569878419: regression failed four old expectations tied to endpoint-retention and two-element skipped identity. Adapted fixtures to new semantics without weakening production checks; `8b1bc3fb2c584553444069bc50baf67451da7233`, CI 47569957643: only the old skipped identity expectation remained failing, corrected in next commit.
- Verification checkpoint `93b5602d9f4972671d4c0353a29d417489f97819`, [CI 47570091948](https://github.com/apathoid/vpn-route/actions/runs/47570091948): both jobs SUCCESS, 253/253 tests (23.042s normal; 48.944s Nix). Actual sing-box 1.14.4, R39 native network matrix (33 configurations), native schema, flake check, package build, module evaluation, installed CLI/completion and lock diff PASS.
- Synthetic 454 URI workload uses 134 Trojan, 118 SS (59 plugin/59 ordinary), 95 VLESS (74 duplicate WS paths/21 REALITY spx), 74 VMess, 33 Hysteria2. This synthetic protocol distribution is a chosen fixture, not a claim about actual feed composition. Assertions: 158 old identities, 85 collision groups (27 Trojan, 24 SS, 19 VLESS, 15 VMess), 348 entries in groups, 73 singles; 421 new unique identities. Existing production synchronize, real native schema and atomic store, only HTTP fetch substituted. Add=421, unsupported=33; reordered and equivalent paths update: added=0 updated=0 unchanged=421 removed=0 unsupported=33. Exact persisted mapping equal; seven native batches each sync.
- Single CI sample (add only, no HTTP): identity set 0.0002s (separate measurement), conversion 0.0188s, names 0.0039s, state validation 0.0203s (nested in publish), native validation 0.4726s, publication 0.0223s, total 0.5569s. No timing threshold or optimization.
- Extended legacy fixture checkpoint `95f4090bd55a4e5e1d76926a46a6ffeaa6e9cabd`, [CI 47570205789](https://github.com/apathoid/vpn-route/actions/runs/47570205789): both jobs SUCCESS, 253/253 (25.943s normal; 44.157s Nix). Native sing-box 1.14.4, R39 matrix, 454 URI import/update with 421 unchanged and seven batches, flake check, build, installed CLI/completion and lock diff PASS. Add sample: conversion 0.0291s, identities 0.0002s, names 0.0054s, state validation 0.0347s (nested in publish), native validation 0.4877s, publish 0.0371s, total 0.5643s.
- Seven added test methods and expanded existing legacy and runtime fixtures. Legacy list/completion/run/check, read-only bytes, v1→v2 counters, native validation failure and atomic replace failure, reader on old inode, credential rotation and name safety; same-label group expansion/contraction, all four protocols, normalized/long labels, duplicate contexts and unsupported transitions. Runtime tests use real digest and rootless shared manager with mocked tunnel; actual privileged networking not executed.
- Three production files only: subscription_converter.py, subscription_state.py, subscriptions.py. No runtime, HTTP, converter format/backend capability, Nix lock/dependencies, sudo or CI architecture changes.

### Acceptance

A01–A08 PASS rootless/Nix at verification checkpoint; A09–A12 UNVERIFIED native; A13 PARTIAL; A14 UNVERIFIED; A15–A17 PASS fixtures; A18 PASS native schema; A19–A24 PASS rootless; A25–A26 PASS for tested rootless lifecycle/snapshot scenarios, native pending; A27 PARTIAL (native security/egress pending); A28–A29 PASS at verification checkpoint; A30 UNVERIFIED. Extended legacy test checkpoint 95f4090b also PASS. Only STATUS.md changed thereafter.

Limits: exact same label/protocol/source endpoint cannot distinguish genuinely distinct configurations; reject rather than guess. Source endpoint replacement changes identity and may leave missing composite references; name reuse in a later transaction remains possible under existing no-tombstones contract. Downgrade to older build after v2 publication unsupported. No real feed, credentials, actual VPN/DNS or privileged network acceptance. Local Nix absent, CI is execution evidence. Next priority is actual user add/update, then native connectivity/egress acceptance. No master merge.

## C02R.6 — Composite Network Compatibility & Runtime Lifecycle Remediation (2026-12-05)

Baseline `346770402452e7213828074f915c321088ddf2ea`; branch `feature/proxy-subscriptions`. Scope R39–R43. Baseline CI 47538782693 both jobs SUCCESS. User-provided review and remediation plan leave R31–R38 accepted in their scope and defer native acceptance.

| Scope | Implementation/evidence |
|---|---|
| R39 | FIXED: common DNS contract derives payload network from compiled/captured validated native outbound.network; absent/empty list means TCP+UDP per pinned sing-box v1.14.4 NetworkList.Build. Plain DNS requires UDP, DoH TCP. Both default/split; no manifest flag, no endpoint transport inference, no structural relaxation or automatic fallback. |
| R40 | FIXED: both serve call sites break current selector batch immediately on accepted stop; deterministic stop→attach and attach→stop cases, pending and immediate accept paths. No IPC/lifecycle state machine change. |
| R41 | FIXED: CLI reports shared tunnel stop requested, not teardown completed; same acknowledgement, exit code and refusal/error behavior. |
| R42 | FIXED: register validated expected TUN immediately after process registration, before reader creation/start; register reader before start, fixed RuntimeError startup reason, local join/is_alive RuntimeError handling, subsequent readers/interfaces still cleaned, nonzero failure. Critical order unchanged. |
| R43 | VERIFIED at runtime checkpoint (rootless and packaged native schema); extended native network matrix and startup diagnostic fixture added afterward, evidence below. |

### Observed evidence

- Runtime checkpoint `4a2c08a5c84ea6bdf26b5321819cca773fcd1cdb`, [CI 47563649134](https://github.com/apathoid/vpn-route/actions/runs/47563649134): both jobs SUCCESS; 246/246 tests (24.510s normal, 45.806s Nix). Native schema, flake check, package build, installed help/completion, module evaluation and lock diff PASS. Native 1.14.4. Unmodified 452 URI workload imported 419/33 unsupported, equivalent update unchanged=419 and seven native processes per sync. Benchmark retained, no performance optimization or new workload.
- `02a3bd2325cda6137d1774ae94ad6846242211be`, CI 47563894369: normal regression 246/246 PASS; added native network matrix batch failed. Upstream QUIC client requires TLS; the new QUIC test fixture omitted it. Corrected both rootless/native QUIC fixtures, no production workaround. This is a new test fixture issue, not a production regression.
- Extended verification checkpoint `02e5a9e3fb0cc901e14ef37ec9d0a76b75c8e1b8`, [CI 47564033154](https://github.com/apathoid/vpn-route/actions/runs/47564033154): both jobs SUCCESS, 246/246 regression (24.366s normal, 46.368s Nix). Actual packaged sing-box 1.14.4: R39 native payload network matrix (33 configurations) PASS, native plugin schema PASS, unchanged 452 URI workload 419 imported/33 unsupported and equivalent update unchanged=419; seven native subprocesses per sync. Flake check, package build, installed help/completion, module evaluation and flake.lock diff PASS.
- Five new test methods: payload matrix over four native protocols, both roles and TCP/UDP combinations; actual root entrypoint with mocked networking and tampered DNS manifest; deterministic selector batches; acknowledgement errors; safe shared startup reason; reader failure/timeout/continuation/order and actual unstarted Thread. Native schema matrix comprises 33 configurations, separate from unchanged full-feed workload.
- Three production files only: cli.py, composite_dns_contract.py, composite_privileged.py. No converter/state/HTTP/identity, backend pin, Nix lock, sudo authority, CI architecture or other runtime changes.

### Acceptance

A01–A08 PASS rootless/Nix at runtime checkpoint; A09–A12 UNVERIFIED native; A13 PARTIAL; A14 UNVERIFIED; A15–A17 PASS fixtures; A18 PASS native schema at runtime checkpoint; A19–A24 PASS rootless; A25–A26 PASS for tested rootless lifecycle/snapshot/role scenarios, native pending; A27 PARTIAL (native security/egress pending); A28–A29 PASS at runtime checkpoint; A30 UNVERIFIED. Extended native matrix and A28–A29 additionally PASS at verification checkpoint 02e5a9e3. Only STATUS.md changed thereafter.

Limitations: no native privileged network, actual DNS connectivity, real provider credentials or real Xeovo import/handshake. DNS check is a necessary payload capability check, not proof of reachability or plain DNS TCP fallback. Reader changes address the specified partial initialization path, not a general atomic resource registration guarantee across arbitrary asynchronous interruption (e.g. existing Popen-to-registration window). Existing unbounded safe cleanup compromise unchanged. Local Nix unavailable; actual GitHub CI is execution evidence. SIP003 edge cases, logging options, capability enumeration and Hysteria2 unchanged. Native acceptance remains the next priority.

## C02R.5 — Subscription Format Compatibility & Final Diagnostics (2026-12-05)

Baseline `334448e414707ac035b590d1c9237329849d78e9`; branch `feature/proxy-subscriptions`. Scope R31–R38 except R35. User reports 74 VLESS URI with matching duplicate WebSocket path in a 452-entry feed; all 419 individually supported entries converted after local normalization. This is user-reported conversion evidence, not full real-feed publication/schema/connection evidence.

| Scope | Implementation/evidence |
|---|---|
| R31 | SOURCE VERIFIED original v2ray-plugin main.go at 7d70ea7a51a79f91f53a490cca40556fa744ce90 versus native v1.14.4. SIP002 materializes host=cloudfront.com for TLS; manual/root native TLS without host remains rejected. Explicit/implicit equivalence and native schema tested. |
| R32 | FIXED: exactly one trailing separator after options; source-only known fastOpen/loglevel/disableAccessLog classified unsupported; Hysteria2 transport password only transient for public-name checks; unknown/forbidden/ambiguous options remain fatal. |
| R33 | FIXED: common DNS contract derives TCP-only plugin role from actual compiled/captured validated outbound, not endpoint network; default/split plaintext reject, DoH/no assigned upstream accept; privileged main entrypoint fixture rejects incompatible manifest before network effects. No new manifest metadata or DNS fallback. |
| R34 | FIXED: aggregate all-unsupported reasons; skip index and fixed reason in identity-transition/duplicate diagnostics; last known good policy unchanged. |
| R35 | UNCHANGED by directive; existing method/fingerprint enumeration retained. |
| R36 | FIXED: VLESS/Trojan ws redundant path only if exact single-decoded equality to nonempty query path; conflict/duplicate/malformed/non-WS rejected; canonical bytes, identity, names, digest, shared admission and composite snapshot equivalence verified. |
| R37 | FIXED: _error requires explicit reason; expected URI/encoding/JSON/field validation diagnostics are fixed and safe, unexpected exceptions remain fatal with generic safe fallback. |
| R38 | VERIFIED rootless and native schema; existing 452 URI workload expanded with 74 duplicated WS paths; real packaged schema and atomic publish/update verified. Real connectivity/native egress pending. |

### Observed evidence

- Initial implementation `32ff771b9812b55d982cb9f4051290f787318c54`, CI 47537944732: one new assertion expected the wrong existing fixed secret-name diagnostic; corrected. Subsequent `cb05b4a5beed650791f4ef3bf1eff022210f37fb`, CI 47538167632: normal regression 241/241 PASS, Nix regression failed new manager admission fixture because it assumed ambient XDG_RUNTIME_DIR; fixture now creates its own mode-0700 runtime directory. No production workaround for test environment.
- Final runtime checkpoint `7a591abe872976cdb7fca1cabf4e1824319e9a88`, [CI 47538345468](https://github.com/apathoid/vpn-route/actions/runs/47538345468): regression/Nix SUCCESS; 241/241 tests (21.963s normal, 36.155s Nix). Native schema, flake check, package build, module evaluation, completion, installed help and lock diff PASS. Native sing-box remains 1.14.4.
- Synthetic 452 URI production synchronization (HTTP fetch substituted): 419 imported, 33 unsupported. 74 redundant WS VLESS paths, 20 other VLESS, 133 Trojan, 59 ordinary SS, 59 SS plugin, 74 VMess, 33 Hysteria2. Actual native schema validation: 7 subprocesses; conversion 0.0200s, native validation 0.4740s, publication 0.0211s, total 0.5691s. Single sample; not an HTTP/real provider benchmark.
- Equivalent update: `added=0 updated=0 unchanged=419 removed=0 unsupported=33`; 7 additional actual native subprocesses and identical persisted profiles. Rootless fixtures verify actual digest calculation for managed and composite profiles plus manager admission. No real network/privileged operations.
- Documentation-only commits after runtime checkpoint. No Nix dependency, lock, sudo policy, state version, identity contract, lifecycle or CI architecture changes.

### Acceptance

A01–A08 PASS rootless/Nix; A09–A12 UNVERIFIED native; A13 PARTIAL; A14 UNVERIFIED; A15–A17 PASS fixtures; A18 PASS native schema (not handshake); A19–A24 PASS rootless; A25–A26 PASS for tested rootless lifecycle/snapshot/role scenarios, native pending; A27 PARTIAL (native security/egress pending); A28–A29 PASS at runtime checkpoint; A30 UNVERIFIED.

Limits: source-only logging options deliberately skipped, strict SIP003 subset (no complex escaping/unknown options), manual TLS plugin without explicit host remains rejected. Composite plugin role requires DoH for assigned DNS; no automatic policy change. No real feed or credentials obtained, no real Xeovo import/handshake or native network acceptance executed. Local environment lacks Nix/sing-box; actual CI is execution evidence. Next step: user repeats real subscription add/update and then native acceptance with private credentials in agreed environment.

## C02R.4 — Mixed Subscription Compatibility & Native Shadowsocks Plugin Support (2026-12-05)

Baseline `cc4f33311d5a529b8e254f410bc0dc5bad0a6970`; branch `feature/proxy-subscriptions`. Scope R25–R30. User-reported feed composition: 452 entries (133 Trojan, 118 Shadowsocks incl. 59 v2ray-plugin, 94 VLESS, 74 VMess, 33 Hysteria2). Theoretical compatible 419, not a measured real provider result.

| Scope | Implementation/evidence |
|---|---|
| R25 | SOURCE VERIFIED against sing-box v1.14.4 SIP003 parser/registry, v2ray transport, TLS and SS dialer/router; D34/D35 link exact upstream files. Native defaults websocket, /, cloudfront.com (non-TLS), mux wrapper 1. TLS without host unsupported; mux counts >1 unsupported; TCP only. |
| R26 | FIXED / rootless: explicit UnsupportedEntry separate from ConversionError; exact transient identity, old identity transition and ambiguity reject update, unknown/malformed/security/schema failure fatal. No state version or writer change; known unsupported protocol envelope retains bounded prior policy. |
| R27 | FIXED / rootless: safe nonempty entry index, protocol and reason, native batch range, aggregated skipped counts, fixed preservation message on update; unknown fields/raw input never printed. |
| R28 | FIXED / rootless and native schema: shared SIP003 subset parser, deterministic canonical options, SIP002 plugin conversion, existing plain/legacy SS retained, R24 retained. Unsupported options not forwarded. |
| R29 | FIXED / contract and native schema: shared immutable contract, top-level Shadowsocks-only built-in plugin, strict root validation, TCP-only outbound and endpoint permissions, preserve explicit host and pinned dial address; standalone exact config/composite sealed memfd/lifecycle unchanged. Default/split/two-proxy compiled guards checked; real native traffic unverified. |
| R30 | VERIFIED rootless and native schema, 452 URI benchmark with actual native binary and atomic store; no privileged or remote checks. |

### Observed evidence

- `24cfe0349d1ee2cad6a87c3f9dd6406659db97df`, [CI 47533953915](https://github.com/apathoid/vpn-route/actions/runs/47533953915): regression/Nix SUCCESS, 234/234, native built-in Shadowsocks websocket/TLS plugin batch and composite schema PASS.
- Final runtime checkpoint `996d1d36808055567df065a4a6a0aa111ca1b6e4`, [CI 47534524910](https://github.com/apathoid/vpn-route/actions/runs/47534524910): both jobs SUCCESS, 235/235 (21.275s regression; 32.060s Nix). Native schema (incl. middle-of-batch and composite both indices), flake check, package build, installed smoke, module evaluation, completion and flake.lock diff PASS. sing-box remains 1.14.4 with existing REALITY patch.
- Synthetic 452 URI test at this checkpoint: real synchronize path with only HTTP fetch substituted, 419 imported/33 skipped, 7 actual native validation processes. convert 0.0431s, native validation 0.4866s, atomic publish 0.0354s, total 0.5790s. Timing is single CI sample, not remote performance or real provider acceptance. No increased resource limits/cache.
- Optional full rootless plugin loopback not executed: native sing-box implements SIP003 plugin on outbound, not corresponding SS plugin server inbound; existing harness only native schema/start-event checks. No external test dependency or custom WebSocket relay added. Native TLS/WS traffic, mux interoperability, DNS/routing/egress and real Xeovo profile compatibility still unverified.
- Local environment lacks Nix/sing-box and direct GitHub DNS connectivity; CI is execution evidence, connector GitHub API supplies commits. No real credentials or authorized NixOS test VM provided.

### Acceptance

A01–A08 PASS rootless/Nix; A09–A12 UNVERIFIED native; A13 PARTIAL; A14 UNVERIFIED; A15–A17 PASS fixtures; A18 PASS native schema (not handshake); A19–A24 PASS rootless incl. conservative update; A25–A26 PASS for tested rootless lifecycle, role/guard and snapshot scenarios, native pending; A27 PARTIAL (native security/egress pending); A28–A29 PASS at runtime checkpoint; A30 UNVERIFIED.

No new dependencies, Nix lock, sudo authority, state format, identity contract or runtime lifecycle changes. Deliberate compatibility limits: strict explicit host for TLS, mux only 0/1, TCP-only including blocked ordinary UDP DNS via composite plugin role, no escaping or unknown options, restricted recognized unsupported envelope (not full parser for unsupported features). No claim that all 419 actual Xeovo entries import or connect. Remaining prior lifecycle native acceptance obligations unchanged.

## R24 — REALITY Subscription Compatibility Fix (2026-12-05)

Baseline: `9714d17e891cf9afed5de1b212270d1796a08a62`, branch `feature/proxy-subscriptions`. User observed real Xeovo import failure `Unsupported REALITY extension (spx/pqv)`; feed contains spx but not pqv. No real URI, credentials or subscription URL were collected.

R24 supersedes R04's rejection of nonempty spx only. The local converter consumes spx in the REALITY branch without emitting native fields; nonempty pqv fails with fixed safe diagnostic `REALITY post-quantum verification (pqv) is not supported`. Existing strict duplicate/unknown parameter and malformed input policy remains. Xray-core reality.go uses SpiderX in the fallback crawler branch after unsuccessful REALITY verification, whereas Mldsa65Verify participates directly in VerifyPeerCertificate. No SpiderX emulation or verification downgrade requested by pqv. Native sing-box version, backport, privileged contract, storage, identity, synchronization, snapshot and runtime unchanged.

### Evidence

- Implementation checkpoint `2bcb8daceb2889320c55ab62cbaec63734bb6b1a`, [CI 47515123682](https://github.com/apathoid/vpn-route/actions/runs/47515123682): regression SUCCESS, 230/230 tests (20.002s), +3 tests with parameterized cases over C02R.3. All old tests retained, except the expected rejection of nonempty spx is replaced with acceptance/equivalence.
- Converter checks: absent/empty/nonempty spx, raw and percent-encoded paths, empty pqv, nonempty pqv alone/with spx, unknown and duplicate keys, malformed escapes, control characters, other security modes. Equivalent normalized outbounds.
- Subscription CLI fixture: plain/Base64, REALITY-only/mixed TLS, inspection of actual generated schema input at mocked native process boundary, list/run/check/completion discovery; update only spx or remove spx gives unchanged counts, names and digest; nonempty pqv refuses publication and preserves last successful profiles/timestamp. Synthetic credentials only.
- Native schema fixture now converts equivalent REALITY URI with nonempty spx and calls the existing packaged sing-box validator. CI 47515123682 Nix job SUCCESS: 230/230 regression tests (33.875s), actual packaged sing-box 1.14.4 with_utls/with_quic, REALITY SpiderX URI conversion and packaged native schema PASS; flake check, package build, installed smoke and lock diff PASS. Local Nix unavailable.
- Baseline C02R.3 final HEAD CI [47510225263](https://github.com/apathoid/vpn-route/actions/runs/47510225263) both jobs SUCCESS.

A17 PASS converter/import fixtures; A18 rootless equivalence and R24 native schema PASS; A29 regression and Nix PASS at implementation checkpoint. A30 remains UNVERIFIED until real successful REALITY connection; all outstanding native network/security obligations from C02R.3 remain. No privileged operations or remote probes performed.

## C02R.3 — Runtime Lifecycle & Final Acceptance Remediation (2026-12-05)

Baseline: `b47ca12f45e7764c56f02e497b8f0ef7a35fb321`, branch `feature/proxy-subscriptions`. Scope R18–R23. No subscription algorithm, dependency, flake.lock, sudo policy or CI structure changes.

| Scope | Implementation / evidence |
|---|---|
| R18 | FIXED source/rootless: privilege-dropped helper-ready revocation before child waits, direct checks in manager/isolated status, guardian waits for cleanup, root entry checks terminal guard comment and drop policy. Full real unprivileged manager/guardian/helper fixture with delayed teardown. Native entry/traffic UNVERIFIED. |
| R19 | FIXED source/rootless: explicit DROP/WAN-down failure status, preserve guard, scoped forwarding cleanup before waits; continue individual cleanup actions, safe diagnosis, nonzero helper/guardian/manager cleanup status, app exit independent. Negative shell/Python fixtures. Native fail-closed UNVERIFIED. |
| R20 | FIXED source/rootless/native event: each composite proxy requires Box.Start INFO event, expected TUN and live process; exact sealed final check/run bytes, bounded private reader drains output after readiness. Two actual synthetic processes and failure fixtures. Actual TUN/remote handshake UNVERIFIED. |
| R21 | FIXED source/rootless: parent owns Popen until peer-PID/digest verified greeting, cancels and waits under per-profile lock on deadline/interruption; early FIFO stop, wait for observed guardian/helper, stale/replaced socket identity protection. Actual deadline before and during guardian, Ctrl+C, restart and existing manager reuse fixtures. Native cleanup may delay return beyond deadline; hard kill not covered. |
| R22 | FIXED rootless: inspect original attachment after foreground command, generic safe disconnect, preserve app exit and direct TTY execution. No immediate notification or raw log replay. |
| R23 | VERIFIED rootless and native event/schema: 227 tests (11 new over 216), negative cleanup paths, real process/socket fixtures; no privileged network tests. |

### Observed evidence

- [47509661426](https://github.com/apathoid/vpn-route/actions/runs/47509661426), commit `e71e1cfc5d486f252440d5fe92869a6e9b8561ec`: both jobs SUCCESS, 227/227 rootless and Nix, native standalone/composite Box.Start event recognized (direct rootless config, no TUN). Full manager/guardian/helper fixture, socket replacement, two proxy stream tests PASS.
- Final runtime checkpoint `91633859e53e5a60a349f52aa2af3f3751b7ca0d`, [47509872530](https://github.com/apathoid/vpn-route/actions/runs/47509872530): both jobs SUCCESS, 227/227 (20.920s runner; 32.792s Nix), native event/schema, flake check, package build, installed smoke and lock diff PASS. Includes late guardian FIFO handling, safe egress reason and nonzero manager cleanup status.
- Test/documentation checkpoint `430830ed88a261a750e1eaa5772d60db4d6c1170`, [47510048876](https://github.com/apathoid/vpn-route/actions/runs/47510048876): regression SUCCESS, 227/227 (20.797s), adds actual Ctrl+C during startup to existing test. Nix job in progress when recorded. No production runtime changes after final runtime checkpoint.
- Upstream vopono 1.0.1 src/daemon.rs waits for guardian child exit and reports exit status; client main forwards signals. Closing vopono stdin while observed guardian cleanup is active is avoided. This is source evidence, not native execution.
- Local environment has no Nix/direct git connectivity. GitHub CI provides execution evidence. No approved NixOS test VM or real credentials supplied; no privileged network operations attempted.

### Acceptance

A01–A08 PASS rootless/Nix at runtime checkpoint; A09–A12 UNVERIFIED native; A13 PARTIAL; A14 UNVERIFIED; A15–A17 PASS fixtures; A18 PASS native schema; A19–A24 PASS prior and retained rootless regression; A25–A26 PASS for tested rootless lifecycle/snapshot/role scenarios, native pending; A27 PARTIAL (native security/egress pending); A28–A29 PASS at runtime checkpoint; A30 UNVERIFIED.

Limits: no atomic guarantee between admission check and app launch; marker removal failure can leave stale unprivileged readiness until helper exit (successful terminal DROP independently denies root entry); both egress operations failing yields unconfirmed state, not a safety guarantee. Observed guardian cleanup is awaited even beyond startup deadline, so stuck native operation can delay return; unobserved pre-guardian fallback retains bounded stop/terminate path. Hard SIGKILL and vopono native teardown/egress require VM. Shared disconnect notification occurs only after app returns. No forced app kill/reconnect. Native acceptance checklist remains unexecuted.

## C02R.2 — final review remediation (2026-12-05)

Baseline: `b92367489f84e723243180143ba4ce45f342d3fe`, branch `feature/proxy-subscriptions`. No architecture expansion, lock change, new sudo authority or privileged network testing.

| Scope | Implementation / evidence |
|---|---|
| R11 | FIXED: bounded name matching, short values exact-only, ordinary URL path/query values not blanket secrets; positive/negative fixtures. |
| R12 | FIXED: separate structural v1 validation from publication/discovery policy. Original C02 converter/names/encoder fixture byte equality, retained names/digest/composite references, explicit update/remove recovery. No migration or silent rename. |
| R13 | FIXED in reviewed source/rootless scenarios: helper nonzero on unexpected backend exit; guardian withdraws readiness; manager rejects greeting and releases socket; isolated status observes guardian identity. Foreground applications not forcibly terminated. Terminal DROP before controlled teardown, WAN-down fallback, guard retained. Native fail-closed and SIGKILL paths UNVERIFIED. |
| R14 | FIXED in source/rootless/native event fixture: upstream Box.Start completion event + live TUN + live process; private anchored scanner discards native output. Composite local budget within existing CLI deadline, optional probe only after readiness. Real TUN initialization/redirect UNVERIFIED. |
| R15 | FIXED: actual composite entrypoint/helper/guardian/CLI diagnostic fixture, exact allowed prefixes, no sentinel disclosure, endpoint resolution preserved. |
| R16 | VERIFIED for locked package and alternate evaluation: unified sing-box minimum 1.14.4 with exact upstream patch, >=1.14.5 native. Reverse dry-run handles exact already-applied patch; actual alternative prepatched package build not performed. |
| R17 | VERIFIED rootless and native schema: 216 tests, inline TLS certificate/pin/client cert/key scalar/list, path rejection, standalone/composite QUIC UDP guard/forwarding generation, actual native startup event on rootless direct config. Real QUIC/TLS connectivity UNVERIFIED. |

### Evidence

- [CI 47500783589](https://github.com/apathoid/vpn-route/actions/runs/47500783589), commit `f127ffa7abcafbab8037f7dae99c21f955e2b7f8`: regression and Nix jobs SUCCESS, 216/216 tests in both, original C02 fixture reproduced byte-for-byte, locked flake checks, package build, installed help/completion smoke, module evaluation, native schema and rootless native Box.Start event PASS. Both upstream TLS files patched; sing-box 1.14.4 with uTLS/QUIC. Alternate nixpkgs input evaluation selected 1.14.7 and module derivation PASS; no alternate build/switch. Lock diff PASS. One-off fixture provenance, benchmark and alternate input steps removed from regular CI after evidence capture.
- Upstream readiness: sing-box v1.14.4 `box.go` Box.Start logs completion only after s.start succeeds (all stages); TUN initialization separately creates interface and auto-redirect. Upstream vopono 1.0.1 `ManagedNamespaceGuard::perform_teardown` retains namespace with unaccounted processes. These source facts do not replace native failure/egress testing.
- Local environment lacked Nix/direct git connectivity. CI is the source of execution evidence. No real subscription, VM, credentials, privileged network changes or native activation.

### R17 measurement

Synthetic diverse UUIDs and longer labels, seconds, same CI run above; not controlled comparison to prior runners.

| Profiles | Conversion | Identity | Native validation / processes | Publication | Discovery | Completion |
|---:|---:|---:|---|---:|---:|---:|
| 20 | 0.0008 | 0.0003 | 0.0330 / 1 | 0.0040 | 0.0019 | 0.0015 |
| 100 | 0.0031 | 0.0021 | 0.1320 / 2 | 0.0065 | 0.0054 | 0.0054 |
| 500 | 0.0136 | 0.0434 | 0.4393 / 8 | 0.0215 | 0.0590 | 0.0597 |
| 1000 | 0.0241 | 0.1569 | 0.8173 / 16 | 0.0482 | 0.1906 | 0.1993 |

Multi 5×200: discovery 0.0707s, completion 0.0709s. Identity/discovery cost increased versus earlier shorter-label fixtures; no new cache or performance threshold. All batches PASS.

### Acceptance after C02R.2

A01–A08 PASS rootless/Nix; A09–A12 UNVERIFIED native; A13 PARTIAL; A14 UNVERIFIED; A15–A17 PASS fixtures; A18 PASS native schema; A19–A24 PASS fixtures; A25–A26 PASS reviewed rootless lifecycle/snapshot/role scenarios, native pending; A27 PARTIAL (native security/failure paths pending); A28–A29 PASS at tested checkpoint; A30 UNVERIFIED. No production readiness assertion. Native acceptance requires agreed NixOS environment and private credentials. Remaining limits: credential matching heuristic (not universal), hard SIGKILL cannot run cleanup, potential retained namespace/root-only resources, real post-failure egress and TUN initialization unverified, old nixpkgs package minimum applies to whole application, alternate prepatched build untested.

## C02R — review remediation (2026-12-04)

Remediation baseline: `662d1c144d86ebadfaf835abf15d33a464a0c8d7`; branch `feature/proxy-subscriptions`. Architecture remains C02: one atomic private JSON per subscription, per-subscription flock, local converter/curl, operation-local ProfileBytes, shared proxy contract, existing VPN lifecycle. No automatic synchronization, extra runtime services, sudo permissions or lock changes.

| Scope | Implementation / evidence |
|---|---|
| R01 | FIXED: exact upstream 39501357a backport on locked sing-box 1.14.4; source ancestry confirms v1.14.5/6/7 contain fix. Patched binary built and with_utls schema tested. Alternative nixpkgs evaluation 1.14.7/module PASS. Actual handshake UNVERIFIED. |
| R02 | FIXED: reserve previous slugs throughout update, identity-based counts; regression for replacement/protocol change and old composite reference. No history/tombstones. |
| R03 | FIXED: reject nonfinite/invalid state and structurally invalid outbounds, all-or-none catalog merge; healthy and manual profiles remain visible; true collisions still fail. Corrupt update does not replace state. |
| R04 | FIXED for supported URI subset: VLESS TLS default chrome; REALITY fp required, missing SNI uses hostname, missing/empty sid, explicit empty packet encoding; reject unknown schemes and nonempty spx/pqv. Known unsupported schemes skip with count; their internals are not converted. |
| R05 | FIXED for reviewed safe manual options: native packet encoding, empty flow, TLS scalar/list and inline material, transport/multiplex/UOT fields, QUIC UDP pin, common strict nested schemas. Unsupported/unsafe options explicitly documented; native connections UNVERIFIED. |
| R06 | FIXED: live process and local TUN before marker; optional probe cannot bypass it; bounded timeout/early exit tested rootlessly. |
| R07 | FIXED: fixed safe stage messages, manager digest race propagated, no raw proxy logs, no stale log replay; secret sentinel fixtures. |
| R08 | VERIFIED (rootless): actual multi-process CLI interleavings, shared attachment/update/remove/re-add/stop deleted idle, isolated captured bytes and lifetime fixtures, all managed composite pairings/roles, manager digest/snapshot races. Native runtime remains UNVERIFIED. |
| R09 | VERIFIED: measured per-profile timeout, bounded native batches and equivalence fixtures; no discovery cache/worker pool. |
| R10 | FIXED affected paths: privilege-drop marker all standalone backends, exact runtime snapshot remains, known secret name checks. Root-only SIGKILL residue documented; broader WG/AWG audit and native adversarial tests UNVERIFIED. |

### Observed C02R evidence

- Patched sing-box build: [47383923469](https://github.com/apathoid/vpn-route/actions/runs/47383923469), commit `80c75e79df38fd6e71fc443e8b8bbd792a749bef`, SUCCESS; exact upstream patch applied to both TLS source files. Backend 1.14.4, Go 1.26.10, linux/amd64, with_utls/with_quic, CGO enabled. Locked nixpkgs unchanged.
- [47386715870](https://github.com/apathoid/vpn-route/actions/runs/47386715870), commit `3d5fbe54c7c3fbdc3fe323e503294966b0e40617`: both jobs SUCCESS, 204 tests. Alternative input `60b0e9b47256a75be59276a980d97f222abafe73`: nix eval --no-write-lock-file --override-input nixpkgs ... selected 1.14.7 and evaluated module derivation; no alternate native build or switch.
- [47387170442](https://github.com/apathoid/vpn-route/actions/runs/47387170442), commit `cdaf78ab829bfe2ad6783e9587e7703bc8fbdeeb`: regression and Nix SUCCESS, 206/206 both suites; native schema for all supported protocols and reviewed manual options, individual/batch equivalence incl. invalid non-final outbound PASS; package/module/smoke/build/lock diff PASS. Test fixture TLS reset may emit a traceback during negative cases; overall unittest exit success.
- Final runtime/test checkpoint `adfed1709833f6cef089f1f701f864f334d64387` adds sanitized resolver failure and a regression. CI [47387877548](https://github.com/apathoid/vpn-route/actions/runs/47387877548) both jobs SUCCESS: 207/207 rootless and Nix, all native schema fixtures, package/module/smoke/build, alternate input evaluation and lock diff PASS. Subsequent commits update docs, remove one-off benchmark and alternate-input evaluation from regular checks. [47388196270](https://github.com/apathoid/vpn-route/actions/runs/47388196270) is final regular CI checkpoint at `dc32572d2744e340e73c7a93ca3cf147e71c402b`; both jobs SUCCESS, 207/207 on runner and Nix; native schema, package build, module evaluation, installed smoke and lock diff PASS.
- No local Nix execution available; CI is the source of build evidence. No real subscription, privileged network test, host firewall mutation or NixOS activation.

### R09 measurements

Actual CI synthetic native checks, seconds. Before: [47385867352](https://github.com/apathoid/vpn-route/actions/runs/47385867352), `1c2da12ba569a1a599e964cc3a0b1137cd5796ad`; after: [47387170442](https://github.com/apathoid/vpn-route/actions/runs/47387170442). Different runners: these are observations, not controlled throughput comparisons. Before also varies by runner (another run validated 1000 in 32.25s; 47386715870 hit timeout after 929 processes).

| Profiles | Before validation / processes | After conversion | After validation / processes | After discovery | After completion |
|---:|---|---:|---|---:|---:|
| 20 | 1.3006 / 20 PASS | 0.0013 | 0.0653 / 1 PASS | 0.0018 | 0.0016 |
| 100 | 6.5016 / 100 PASS | 0.0046 | 0.1338 / 2 PASS | 0.0058 | 0.0060 |
| 500 | 32.5050 / 500 PASS | 0.0183 | 0.5367 / 8 PASS | 0.0274 | 0.0289 |
| 1000 | 60.0019 / 923 FAILED_OR_TIMEOUT | 0.0363 | 1.0747 / 16 PASS | 0.0542 | 0.0563 |

Before conversion: 0.0017/0.0048/0.0215/0.0425s. After identity: 0.0002/0.0009/0.0042/0.0075s; publication: 0.0263/0.0076/0.0306/0.0747s. Multi 5×200: after discovery 0.0552s, completion 0.0554s; peak self RSS 38012 KiB, peak child RSS 78380 KiB (not sum or full process-tree RSS). Batch cap 64 profiles/512 KiB, same 60s total deadline, individual 64 KiB config guard, unique tags. No discovery optimization. Reproduce via [NIX_AND_CI](../NIX_AND_CI.md).

### Acceptance after C02R

A01–A08: PASS (regression and Nix checkpoint). A09–A12: UNVERIFIED native. A13: PARTIAL (source/module/store synthetic checks; native authority pending). A14: UNVERIFIED native security audit. A15–A17, A19–A24, A28: PASS for rootless fixtures. A18: PASS native schema, not handshake. A25–A26: PASS for reviewed rootless lifecycle/snapshot/role scenarios, native pending. A27: PARTIAL / native UNVERIFIED; exact capture and negative fixtures are not a privilege proof. A29: PASS on 207-test runtime and regular CI checkpoints. A30: UNVERIFIED. No production readiness assertion. Native checks require agreed NixOS VM and private credentials; no real user data in Git/CI.

### Historical C02 evidence (before C02R)

## C02 — historical implementation checkpoint; native acceptance pending (2026-12-04)

Implementation baseline: `ba519135124a9bba17e6951ac7fdbf3b0f82c3e7`. Planning HEAD: `59a61b10c90c2c33582deca76f343f5a34d5db1e`. Branch: `feature/proxy-subscriptions`. Directive: [C02_PROXY_SUBSCRIPTION_MANAGEMENT.md](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md).

C02.0–C02.7 implementation includes local URI conversion, atomic private state, manual sync CLI, unified catalog, profile/dependency snapshots, independent root-side proxy validation/check-use binding, package/docs and regression coverage. No automatic update, new backend/service/sudo permission or nixpkgs lock change. Historical code checkpoint: `5284ae69e4dda4611c83d4f79a7ded999862046a` (includes final affected-path readiness marker privilege drop).

### Observed evidence

- Final code checkpoint `5284ae69e4dda4611c83d4f79a7ded999862046a`: [CI 47380723059](https://github.com/apathoid/vpn-route/actions/runs/47380723059), both jobs SUCCESS, 191/191 in runner and Nix, 17 flake checks, native schema PASS, package build and lock diff PASS. Subsequent commits are documentation only.
- CI [47380359321](https://github.com/apathoid/vpn-route/actions/runs/47380359321), commit `822b24f451ff21c699bb02d61d80a62b99c00f06`: regression and nix jobs SUCCESS; `bash scripts/check.sh` 191/191, 38 new tests relative to C01, Python 3.12.16; Nix regression 191/191 with Python 3.14.8; AST/JSON/Bash checks, locked flake check, package build, module evaluation, installed smoke, lock unchanged. No native privileged network checks executed.
- Native sing-box **schema only**: locked sing-box 1.14.4 (with_utls, Go 1.26.10, linux/amd64), VLESS REALITY/Vision, VMess WS/TLS, Trojan gRPC/TLS, SS synthetic configurations PASS. No handshake or real endpoint.
- Real local HTTPS fixtures: CA/hostname rejection, same-origin redirect, UA, size, HTTP error/empty/downgrade; mocked/fake child fixtures for timeout, redirect limit, secret transport. No external URL or real credentials.
- Process/filesystem fixtures: flock, interruption before replace, durability uncertainty after replace, reader on old inode, corruption, unsafe mode/symlink, last good, no-op digest, identity and collisions. Rootless AF_UNIX shared manager remains active during update/remove; changed expected digest rejected before launch. Composite snapshot compiles two old managed outbounds after removal. Existing WG/AWG/proxy composite and session regressions retained.
- Rootless independent proxy validation: full standalone config comparison, endpoint/network mismatch, nested unsafe options, nofollow/fstat capture, replacement after capture, existing sealed memfd composite tests. This is not a native privilege proof.
- Locked dependencies observed in CI: nixpkgs `f9a75f41be3a74eab55d3a7679d34ad6cc0da977`, curl 8.22.0, vopono 1.0.1, wireguard-tools 1.0.20260223, amneziawg-tools 3.1.20260812, amneziawg-go 3.1.20260828, dnsmasq 2.93, nftables 1.1.7, iproute2 7.2.0, OpenSSL 3.5.9 (test/TLS). Converter project-local GPLv3 Python stdlib; no third-party converter. See [DECISIONS](../DECISIONS.md).
- Local environment lacked Nix and direct Git connectivity; changes and CI evidence via GitHub API. Intermediate failures: Nix sudo assertion string context (fixed assertion only), NSS mock fake paths (adjusted test boundary), schema fixture relative path, TLS fixture import and missing Content-Length (fixed). No privileged network test on local host.

### Acceptance assessment

| IDs | Assessment | Evidence / remaining |
|---|---|---|
| A01–A08 | PASS (rootless / Nix) | Existing regression and package/module/smoke checks; system activation separate |
| A09–A12 | UNVERIFIED | Native tunnel, egress/DNS, fail-closed, lifecycle/TTY |
| A13 | PARTIAL | Synthetic fixtures and unchanged sudo module, package evaluation PASS; actual system/store and native authority audit pending |
| A14 | UNVERIFIED | Independent adversarial privileged audit/VM checks outstanding; WG/AWG pre-existing file/marker handling not audited in C02 |
| A15 | PASS (fixture) | add/list/remove, failed/duplicate add, private stdin and mocked hidden prompt |
| A16 | PASS (fixture) | Real loopback HTTPS + fake-child/redirect/bounds/timeouts |
| A17 | PASS (fixture) | Four URI schemes, plain/Base64, malformed/unsupported, golden fields |
| A18 | PASS (schema) | Native locked sing-box check and golden REALITY/Vision/TLS/transport fixtures; real handshake A30 |
| A19 | PASS (fixture) | Reorder, rotation/endpoint, collision and duplicate rejection |
| A20 | PASS (fixture) | Atomic publication, interrupted writer, durability exception |
| A21 | PASS (fixture) | HTTP/parse/schema failure leaves last good; no-op digest |
| A22 | PASS (primitive fixture) | Process lock/reader independence; full CLI interleavings not exhaustively tested |
| A23 | PASS (fixture) | Private scopes, modes/symlinks, manual collision/recovery |
| A24 | PASS (fixture) | Existing list/run/check/completion + managed discovery, reserved command and management conflict |
| A25 | PARTIAL | Shared attachment/update/remove/status and digest refusal observed; dedicated managed isolated and deleted active stop scenarios not fully exercised, native lifecycle UNVERIFIED |
| A26 | PARTIAL | Composite same-subscription snapshot after update/remove and manager mismatch tested; exhaustive managed WG/AWG pairings/roles and forced startup interleavings pending |
| A27 | PARTIAL / native UNVERIFIED | Rootless capture/contract/secret fixtures and sealed memfd; independent native A14 negative tests not run |
| A28 | PASS (fixture) | Sequential update all, independent failures and offline list/management |
| A29 | PASS on tested checkpoint | Locked flake/package/module/smoke/schema and regression jobs |
| A30 | UNVERIFIED | No approved VM, private REALITY URL or real backend egress/DNS/guard evidence |

Do not treat as production-ready. C02 acceptance is not fully closed. Next: independently review the privileged boundary and missing rootless scenarios; agreed native test VM for A09–A14/A27/A30, including actual Xeovo or equivalent REALITY, two shared attachments, isolated, update/remove, composite WG/AWG in both roles, DNS/egress/guard and teardown. No real credentials in Git/CI. See [acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md).

## C01 repository bootstrap (historical)

**2026-11-29.** Импорт baseline из пользовательского архива `vpn-route.zip` (SHA-256 `3db08638eeac3b051e52b49d2ff7e371f004ceba922a839db420e73ded9a0680`, исходные файлы 2026-11-09). Runtime Python/Bash и completion сохранены byte-for-byte; tests перенесены с адаптацией путей и shebang тестовых fixtures. Изменены только packaging/system module, структура и документация. Не переносятся исторические verification logs, audit dumps, архивный SHA256SUMS и временные файлы: они не активная спецификация. Changelog консолидирует существенные изменения; оригинальный архив остаётся источником historical details.

## Evidence

- OBSERVED: `python -m unittest discover -s tests -q` в исходном архиве — 153/153, exit 0, Python 3.13 (Linux).
- OBSERVED: `bash scripts/check.sh` в новой структуре — 153/153, exit 0, AST parse Python, JSON examples и Bash syntax PASS; реальные локальные PTY/FIFO/AF_UNIX fixtures, не VPN E2E.
- SUPPORTED: источники runtime и completions идентичны исходному архиву; профильные примеры содержат placeholders, тесты — синтетические значения; реальные приватные profiles и исходные логи не включены. Не заменяет security audit.
- OBSERVED: target repository baseline `e6ba38cb19581ec47ba520ec907d4fd5056f4c4b` contains GPL v3 LICENSE; GitHub integration denied both blob creation and branch creation (HTTP 403). At preparation time the installation authorized only Role Orchestrator; no remote refs were modified. Before publication the user granted access to vpn-route, and the installation repository list confirmed it; the target HEAD and LICENSE were unchanged.
- UNVERIFIED: locked Nix package/apps/module, ShellCheck и CI до выполнения соответствующих checks; в локальном окружении Nix и ShellCheck отсутствуют. Lock pin взят из reference Role Orchestrator (`f9a75f41be3a74eab55d3a7679d34ad6cc0da977`), его VPN backend compatibility ещё не подтверждена.
- UNVERIFIED: реальный NixOS switch/daemon, WireGuard/AWG/sing-box, composite routes/DNS/DoH, actual nftables/kill switch, privilege boundary under adversarial input и global VPN coexistence. Не утверждать production readiness по baseline.

A01–A07: rootless regression PASS (объём тестов в матрице); A08: UNVERIFIED до Nix CI; A13: исходники проверены, module/store и authority native checks pending; A09–A12/A14: UNVERIFIED. [Acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md).

## Next

Сначала получить результаты CI конкретного commit и зафиксировать native versions; при необходимости устранить packaging defects без изменения поведения. Затем native test VM и independent privileged audit. Вопрос совместимости при включении global VPN — отдельное исследование (без отключения guard). Существующий `LICENSE` из начального GitHub-коммита сохранён побайтово (GNU GPL v3). [Implementation plan](IMPLEMENTATION_PLAN.md).
