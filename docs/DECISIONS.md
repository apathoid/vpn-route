# Architecture decisions

These decisions record the concept, alternatives and constraints; they do not prove native correctness. Decisions are chronological; superseded historical decisions retain IDs and rationale. Consult current subject contracts for operative behavior.

| ID | Decision | Alternative and tradeoff |
|---|---|---|
| D01 | Backend-first: vopono/native tools own capabilities; vpn-route coordinates | New VPN runtime is unnecessary; native version compatibility remains a dependency |
| D02 | Profile-agnostic logical paths and backend kind | No hardcoded wrk, service or host names; duplicate profile names rejected |
| D03 | Shared default, isolated on request; AF_UNIX attachments and idle timer | Per-run tunnel slower; permanent tunnels need extra lifecycle. No active hot-reload |
| D04 | Direct TTY through namespace entry and privilege drop; daemon retains guardian | PTY relay harms shell interaction; narrow !use_pty requires explicit sudo policy |
| D05 | Immutable root helper, explicit user authority, private profiles | No arbitrary root shell or credentials in store. NOPASSWD sensitive; audit required |
| D06 | IPv4 pinned endpoints, per-namespace fail-closed routing, scoped host rules | No automatic direct fallback; depends on host network/firewall/native backend |
| D07 | Composite owns routes/DNS; two native adapters | No nesting VPN daemons; exactly two tunnels and one split CIDR set; no automatic failover |
| D08 | dnsmasq suffix routing, explicit DoH relay, NSS isolation by backend kind | Do not duplicate dnsmasq or globally mask resolver; application can use own DNS/IPC |
| D09 | Setup readiness distinct from reachability; optional probe, explicit check, host ping | No mandatory external request at every attach; ready marker is not handshake |
| D10 | Nix flake + lock, opt-in module, explicit users/profileDir | No hardcoded UID or forced firewall. Package alone is not native setup |
| D11 | Import baseline without runtime rewrite; src/, nix/, tests/, docs/, .agents/ by purpose | No JS/Node architecture copy from RO or premature generalization; historical one-off logs not spec |
| D12 | Separate regression, package build and native acceptance | Mocks do not prove namespace/kill switch; root tests only in approved environment |

## C02 — implementation decisions

| ID | Decision | Alternative and tradeoff |
|---|---|---|
| D13 | Subscription is an ordinary proxy profile source; explicit manual sync, one local converter | No new backend, daemon/timer or provider registry; auto-update deferred |
| D14 | Private XDG state per canonical profileDir, atomic last-known-good publication, per-subscription writer lock | One JSON, readers do not wait for fetch; no generations/cache/DB. Compilers only need stat/read_bytes/read_text, so ProfileBytes simpler than generations |
| D15 | Historical: exact label+protocol, unlabeled protocol+endpoint+port; strict duplicate rejection, deterministic ASCII slug/suffix, retained names; reserve old slugs during update, operation-local ProfileBytes | No fuzzy matching/global transaction/restart. Identity part superseded by D44–D46; reservation/snapshot retained |
| D16 | Untrusted remote outbound common safe contract, independently validate consumed root bytes | No trust in managed marker or unsafe passthrough. Root-only canonical standalone snapshot, captured composite config/sealed memfd. Strict nested schema; stream TCP/manual QUIC UDP, SS tcp/udp/both; plugin exception later D34–D35; no new sudo |

### Converter and dependency decision

D17 — bounded local Python stdlib converter (src/subscription_converter.py, initial commit 8241602a8e17e23fdddbdd9867cbbc64a43cd7dd, GPLv3 project license). Researched candidates: sub2singbox (MIT, returns None on parse errors and verbose diagnostics may echo input), subscription-converter (redistribution license not established), sub-store-convert (broader JS workflow, external actions not excluded), sing-box-subscribe-cli / other Go converters (mapping completeness and safe invocation not established). Full proof of suitability not obtained; no third-party converter introduced. Local parser covers four URI schemes and two envelope formats, rejects ambiguous/malformed supported inputs, skips known unsupported schemes with count, rejects unknown schemes, no external I/O or native protocol implementation. Maintain mapping and golden fixtures; unsupported options fail rather than silent loss (later explicitly recognized skips, D33).

D18 — existing curl with explicit immutable CA trust, same-origin HTTPS redirects, full fetch deadline 30s, 8 MiB cap; native check separately bounded 60s. No external conversion/endpoint DNS/probes. Actual locked Nix schema check with sing-box 1.14.4 and with_utls: PASS on b78b6833e6d4c570d3f97cc243acd7ff298c5ea5, CI run 47379481796. No change to nixpkgs lock. Native handshake and adversarial VM acceptance remain UNVERIFIED.

D19 — retain existing session key and digest algorithm for manual profiles; managed digest is canonical outbound bytes. Composite direct dependencies are captured from one discovery and compiled from the same bytes. Root-only copy is cleaned on normal exit; abnormal SIGKILL may leave root-only runtime files, no background cleanup added.

See [C02](roadmap/C02_PROXY_SUBSCRIPTION_MANAGEMENT.md), [SUBSCRIPTIONS](SUBSCRIPTIONS.md) and [STATUS](roadmap/STATUS.md).

## C02R — review remediation

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D20 | Exact upstream REALITY backport on locked sing-box 1.14.4; native >=1.14.5 | Known fix 39501357a is in v1.14.5 and subsequent verified tags; keep nixpkgs lock without fork or TLS compensation. Alternative 1.14.7 evaluation confirmed, handshake not confirmed. |
| D21 | Reserve all prior slugs during update; atomically validate document before discovery merge | No historical registry; unknown schemes/invalid states do not become silent deletion; genuine manual conflict remains error. |
| D22 | Safe native options under common contract; TUN readiness before optional probe; fixed safe diagnostic reasons | No arbitrary passthrough or raw logs; root-only snapshot retains known SIGKILL lifetime. |
| D23 | Native schema validation bounded batches (64 / 512 KiB) after individual structural checks | Per-profile check reached 60s timeout at 1000 profiles. Upstream check invokes box.New, constructing all outbounds; invalid non-final outbound fixture confirms rejection. Runtime still validates exact single-outbound config; no cache/worker pool or discovery optimization without measured need. |

## C02R.2 — final review remediation

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D24 | Separate v1 structural validation from public-name policy; short auth values only whole-name match; known long values substring; bounded URL token candidates | Ordinary URL path/query values are not automatically secrets. No migration/version bump/rename; sensitive legacy document omitted from catalog but explicit update/remove possible. No universal detection claim. |
| D25 | Existing process ownership propagates backend failure; terminal DROP before controlled teardown; no forced app termination | No new watchdog; manager uses guardian PID/start ticks and ready marker, checks before greeting; isolated status observes same identity. Upstream vopono 1.0.1 preserves namespace with unaccounted processes. Native crash/fail-closed proof still pending. |
| D26 | Standalone waits native Box.Start INFO event plus TUN and liveness | Upstream box.go logs only after all startup stages; private scanner discards native output, no fixed extra delay/remote probe. Composite startup uses available outer deadline. |
| D27 | Unified package minimum sing-box 1.14.4 with exact backport, >=1.14.5 native | Older schemas unverified; consciously apply to entire package rather than multiple dependency selections. Exact reverse dry-run handles an already-backported 1.14.4, no new options or lock updates. |

## C02R.3 — runtime lifecycle

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D28 | Revoke existing helper-ready; check both markers; privileged terminal DROP comment | No new registry/event protocol, no atomic admission claim. Marker operation after privilege drop; root entry uses guard, not caller marker. |
| D29 | Remove scoped forwarding before waits; explicit nonzero on DROP + WAN-down failure | Preserve original guard; best-effort cleanup continues after individual failures, no universal firewall recovery. Native proof pending. |
| D30 | Composite Box.Start private bounded stream reader per native process | No generic supervisor/logging framework. Sealed check/run config, same readiness predicate, no network probe. |
| D31 | Startup child ownership until valid greeting; cancel under existing lock; observed guardian teardown awaited | PID-checked handoff and owned socket identity. Slow native cleanup may delay return; avoid killing a helper during protective cleanup. No forced application restart/kill. Shared diagnostics inspect only original attachment after app exits. |

## R24 — REALITY extension compatibility

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D32 | Ignore REALITY `spx`, reject nonempty `pqv` | Supersedes the R04 rejection of both nonempty extensions. SpiderX is Xray fallback crawler behavior, not required for successful REALITY authentication; sing-box does not reproduce it. ML-DSA-65 verification requested by `pqv` must not be silently downgraded. No provider-specific behavior, native schema or runtime changes. |

## C02R.4 — mixed subscription/native plugin

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D33 | Explicit unsupported outcome, exact identity check before update | Keep prior strict fatal invalid/unknown/security/schema policy; skip only known validated capabilities, do not silently remove old identities, no persistent registry or merging. |
| D34 | Built-in v2ray-plugin WebSocket subset, shared pure parser in immutable contract | sing-box v1.14.4 [plugin.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/plugin.go) maps registered constructors, no exec; [args.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/args.go) accepts escaping/first duplicate; reject ambiguous syntax rather than emulate all SIP003. [v2ray.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/v2ray.go) uses websocket/path=/, HTTP Host=cloudfront.com, TLS server address if host absent, mux default 1, positive values wrap VMess mux destination; external [CLI](https://github.com/shadowsocks/v2ray-plugin/blob/master/docs/CLI.md) uses mux count, so >1 unsupported. TLS requires explicit host to preserve both authorities; cert/certRaw rejected. [WebSocket client](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/v2raywebsocket/client.go) dials pinned serverAddr with separate HTTP Host, [std TLS](https://github.com/SagerNet/sing-box/blob/v1.14.4/common/tls/std_client.go) verifies certificates by default. [obfs.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/obfs.go) default http, intentionally out of scope. |
| D35 | Plugin TCP-only native network and endpoint permissions | [SS outbound](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/shadowsocks/outbound.go) sends ordinary UDP directly through dialer, not plugin. [Router](https://github.com/SagerNet/sing-box/blob/v1.14.4/route/route.go) rejects unsupported network. Disable independent UDP path via explicit native network and strict guard metadata; no automatic UoT/mux or new transport. Native packet proof pending. |
| D36 | Fixed contextual diagnostics, transient aggregate reasons | Keep safe exception boundaries, entry indices not identity; batch schema range not exact attribution. No raw logs/URI or diagnostics registry. |

## C02R.5 — source-specific normalization and final diagnostics

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D37 | Exact duplicate WS path equivalence | VLESS/Trojan only for ws and exact equality after separate single URI/query decoding; no ambiguous fallback, no provider-specific behavior or native change. |
| D38 | SIP002 source defaults, strict manual/root | Original v2ray-plugin [main.go at 7d70ea7](https://github.com/shadowsocks/v2ray-plugin/blob/7d70ea7a51a79f91f53a490cca40556fa744ce90/main.go) defines host=cloudfront.com, websocket.Config Header Host=*host, TLS ServerName=*host. Native [v2ray.go v1.14.4](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/v2ray.go) falls back to serverAddr for TLS when host absent. Materialize default only in SIP002. [Native args.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/args.go) accepts one trailing separator; reject duplicates/escaping. Original fastOpen and disableAccessLog are presence flags, logConfig controls only logs (case-insensitive known levels; unknown rejected by local strict subset); classify these as unsupported rather than silently discard. Original password enters hysteria2.Config only; preserve transient auth check, reject in WebSocket mode. |
| D39 | Reject incompatible composite DNS assignment | Actual validated plugin outbound is TCP-only; endpoint network alone cannot infer UDP payload capability. Reuse DNS contract in compiler and root over captured configs; reject plaintext DNS for plugin role, no fallback or new forwarder. |
| D40 | Complete fixed reasons and transient skip context | Require reason in every _error invocation, preserve safe fallback; add skipped index/known credentials only for current operation, aggregate all-unsupported reasons. No new state or identity scheme. |

## C02R.6 — generalized DNS and runtime lifecycle remediation

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D41 | Generalize D39 using outbound.network | Pinned sing-box [NetworkList.UnmarshalJSON/Build](https://github.com/SagerNet/sing-box/blob/v1.14.4/option/types.go), [router](https://github.com/SagerNet/sing-box/blob/v1.14.4/route/route.go), and [VLESS](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/vless/outbound.go), [VMess](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/vmess/outbound.go), [Trojan](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/trojan/outbound.go), [SS](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/shadowsocks/outbound.go): native network list is payload capability, empty default both; require UDP for plain DNS and TCP for DoH. No additional manifest metadata, framework or structural relaxation. |
| D42 | Stop acknowledgement terminates admission immediately | Break current selector batch on accepted stop; earlier attachments still cause refusal. Existing IPC/exit codes/cleanup unchanged. CLI acknowledges request, not completion; no wait protocol. |
| D43 | Register expected TUN before reader start and isolate reader cleanup failure | Keep reader registration before start (including asynchronous interruption); after process registration record validated interface before reader initialization. Catch reader RuntimeError locally, report fixed reason, continue remaining readers/interface cleanup and return nonzero. No universal lifecycle framework; critical cleanup order and bounded reader join unchanged. |

## C02R.7 — endpoint-aware profile identity

| ID | Decision | Rationale / tradeoff |
|---|---|---|
| D44 | Supersede D15: exact source label (if any), protocol, server and port | Real feed diagnostics reported 85 old collision groups, 348 entries, distinct endpoints in every group. No provider heuristics, DNS, auth/transport discriminators or deduplication. Endpoint replacement creates new identity; reserve old slugs during update, no tombstones. |
| D45 | State v2 with strict v1 read and lazy atomic upgrade | Old identities valid only with original version; derive effective identity after validation, compare retained entries by it. Successful sync writes v2; failure preserves old version/profiles. No automatic downgrade/backup or migration framework. |
| D46 | Shared identity and contextual safe collision diagnostics | Same identity for supported, parsed unsupported, validated stored profiles, counters and slug mapping. Check labels/slug against known auth material; no raw identity in errors. Keep existing deterministic hash suffix and strict duplicate rejection. |


D45 — C02R.8 (historical duplicate ID, retained as written; distinct from D45 state migration): reuse the captured invocation catalog, retain independent shared-manager digest checks, and distinguish check HTTP status from owned-runtime cleanup. Ordinary launcher status, shared idle lifetime, and critical teardown ordering are unchanged. Bash active job lookup and native jobspec signals replace polling completed job records; AWG absence is established only from a successful link inventory. No supervisor, cache, or additional dependency.

## C04 / C04R.1 — last-check observations and presentation

- Use private SQLite for one latest result per logical profile, canonical directory and check type; latest committed reset wins, individual conditional commits preserve partial progress. Retain native rollback recovery and read-only list; no WAL, history, cache or repair framework. The store is informational, never a runtime admission authority.
- Keep native check/ordinary run ownership separate. Shared admission binds the existing greeting kind and digest; cold startup receives the expected kind in addition to the existing digest. Interrupt waits before ownership; release only the owned child/attachment. No scheduler, new fingerprint format or manager protocol.
- Rich belongs only to the unprivileged CLI and test environment. Keep native diagnostics in verbose/timing within existing safety boundaries; compact output reports known reasons or actual codes. No generic relay. Rendering consumes bounded progress snapshots, not the runtime.

## C05.0 — native concurrency prerequisite

- Stop parallel VPN admission at the backend boundary on source-supported vopono 1.0.1 subnet allocation and shared NAT/bridge teardown races. Do not compensate with a check-local mutex or new scheduler. See [implementation record](roadmap/C05_IMPLEMENTATION_RECORD.md) for evidence and open native ownership work.
- GC snapshots existing tagged rule handles before successful namespace inventory; no second lookup by reusable tag. An unsuccessful deletion is accepted only if a successful re-inventory confirms handle absence. Keep ordinary owned teardown and privileged authority unchanged; arbitrary external chain replacement is not verified.

## C05-A.0 — native lifetime decision checkpoint

Retain current guardian runtime; do not implement a speculative lifecycle lock or replace it with explicit persistent namespaces. Native create-only deliberately detaches, explicit stop can terminate user processes and name removal does not certify complete native cleanup. Guardian autonomous teardown and daemon response-before-Drop leave unproven completion and crash boundaries. Neither parallel production option is selected until authorized comparative evidence establishes a minimal safe mechanism. No new recovery engine or native patch. Independent CLI selection uses repeatable explicit --target instead of interpreting positional tokens by catalog existence. See [record](roadmap/C05_IMPLEMENTATION_RECORD.md).

## C05-R2 — confirmed backend allocation blocker (2026-12-16)

[Exact native VM research](roadmap/C05_R2_NATIVE_LIFECYCLE_RESEARCH.md) on `21846761d0596e9eb23b95331ff400b838ac93d6` reproduced two simultaneous vopono 1.0.1 create-only calls succeeding and allocating the same host veth address/subnet 10.200.1.1/24 to **two distinct namespaces**. Guardian owner SIGKILL left namespace/WG/veth/routes even after both post-loss synthetic HTTP requests were blocked. Explicit native stop `vopono stop namespace NAME --json` did terminate the owned synthetic app and remove the named persistent namespace, but the operation is destructive and not an exclusive cross-invocation ownership or shared-resource transaction. A hybrid cannot remove the native allocation hazard. Upstream 1.0.2 / master #390 improve lock/teardown handling but not the relevant allocator or shared table lifecycle.

**Decision:** treat C05-R2 investigation as complete with a reproduced Native Safety Gate blocker. Preserve production sequential guardian. Do not introduce parallel VPN executor, cross-process speculative locks, persistent registry/recovery, native patches or expanded privileges. Only reconsider with independently verified native atomic resource allocation, scoped shared-table lifetime, durable owner-safe cleanup and complete teardown barriers, including abnormal process loss. Rootless speedup and isolated explicit stop alone are not acceptance. C05 product scope stays partial; no PR/merge.
