# Changelog

## Unreleased — C01 repository bootstrap

- Import existing Python/Bash VPN runtime, tests, shell completions and synthetic examples; move source under `src/`, packaging under `nix/`, keep public CLI behavior.
- Add Nix flake with locked nixpkgs, default package/app, dev shell, regression/package/smoke checks and NixOS module. Explicit opt-in `services.vpn-route` users and profile directory replace machine-specific UID.
- Consolidate product/architecture/configuration/CLI/security/diagnostics docs, development guidance and acceptance matrix; GitHub Actions CI.
- No new VPN protocol, global VPN handling, route semantics or privileged operation. Full native verification remains pending.

## Imported baseline — 2026-11-09

- `check`: isolated HTTP(S) GET, optional shared mode, host ICMP endpoints, recursive groups, flat collision resolution, explicit PASS/FAIL and grouped color output.
- Shared lifecycle: separate attach/status/control handshake, EOF/idle handling, stop protection, no status polling keeps tunnel alive.
- Composite DoH: RFC 8484 wireformat relay, pinned IPv4 TLS, explicit upstream route, no plaintext fallback, uid/gid drop and cleanup.
- Composite proxy: one supported outbound, managed TUN, pinned endpoint and retained TLS SNI/HTTP Host, loopback DNAT compatibility. WG, AWG and proxy combinations under common two-connection policy.
- Composite DNS: dnsmasq explicit config, `--pid-file`, preflight; standalone NSS wrapper remains independent of composite resolver masking.
- Composite AWG: userspace backend, preserved obfuscation parameters, up to 4096 input CIDRs, canonical collapse, nftables interval set and batched routes. AllowedIPs coverage against union, independent manifest file binding.
- Initial CLI: recursive profiles, immutable narrow privileged helper, direct TTY, common/shared and isolated namespaces, status/gc, Bash/Zsh completion.

Prior archive reported 153 regression tests PASS; Nix build and actual VPN/firewall/DNS acceptance not performed in its verification environment. Historical audit traces and checksum lists were not imported as active spec; see STATUS for provenance and current evidence.

## Unreleased — C02 proxy subscription management

- Add manual HTTPS subscriptions, plain/Base64 URI conversion, atomic private state and unified logical proxy profiles.
- Capture selected profile/dependencies for shared digest and runtime compilation; preserve active sessions on update/remove.
- Share strict proxy contract, preserve hostname-derived authority and bind privileged check/use to captured configuration; reject unsafe manual passthrough.
- Add offline schema check and installed subscription smoke; correct Nix module assertion string context without changing sudo rules.
- Native VPN acceptance remains unverified; see roadmap STATUS.

## Unreleased — C02R review remediation

- Backport upstream REALITY ClientHello fix for locked sing-box; select native fixed versions with alternative nixpkgs.
- Prevent within-update identity reassignment; isolate corrupt subscription state, reject unknown URI schemes, preserve supported VLESS defaults and explicit empty packet encoding.
- Restore safe manual native options including QUIC UDP pin; require live TUN before standalone readiness and drop privileges before all standalone readiness marker writes.
- Preserve stage-specific safe diagnostics, add credential-name checks and process/lifecycle/composite regression fixtures.
- Bound native schema batches after measured per-profile timeout; keep manual sync, single atomic JSON and existing session/runtime architecture. Native VPN acceptance remains UNVERIFIED.

## Unreleased — C02R.2 final review remediation

- Accept normal subscription URL path/query components and short credentials; preserve valid C02 v1 state and explicit recovery of sensitive legacy names.
- Propagate backend/helper/guardian failure, reject new shared attachments to failed runtime and invalidate isolated status without killing user applications; retain guard and close egress before controlled teardown.
- Require native Box.Start completion before standalone proxy readiness, align composite startup/probe budgets, preserve safe composite and endpoint diagnostic causes.
- Define unified sing-box minimum and idempotent exact upstream backport; add targeted rootless and native schema fixtures, including inline TLS and QUIC UDP guard generation. Native VPN acceptance remains UNVERIFIED.

## Unreleased — C02R.3 runtime lifecycle

- Revoke helper readiness before waiting for backend teardown; shared/isolated status no longer treats a revoked runtime as ready, and privileged entry refuses terminal DROP.
- Report unconfirmed egress closure if both guard insertion and WAN-down fail; continue scoped cleanup without removing original guard.
- Require native Box.Start completion for each composite proxy, in addition to expected TUN and liveness.
- Cancel only the manager created by an unsuccessful startup under the existing lock, wait for guardian cleanup, preserve application TTY and exit code; report shared disconnect after foreground exit.

## Unreleased — R24 REALITY subscription compatibility

- Accept REALITY share links containing Xray SpiderX (`spx`) without changing normalized profiles or digest. SpiderX behavior is not reproduced by sing-box. Reject nonempty `pqv` with a specific safe diagnostic, preserving last known good on failed update.

## Unreleased — C02R.4 mixed subscription compatibility

- Import SIP002 Shadowsocks with the built-in sing-box v2ray-plugin WebSocket subset, including explicit TLS authority; TCP-only endpoint policy, no external plugins.
- Skip explicitly recognized unsupported capabilities with aggregated reasons, fail atomically on invalid input or previously supported identities becoming unsupported; preserve state v1 and last known good.
- Report safe entry indices, known protocol and specific conversion reasons, without raw URI/options/credentials.

## Unreleased — C02R.5 subscription format compatibility

- Accept redundant VLESS/Trojan WebSocket URI path only when exactly equal to query path after single decoding; preserve logical names and profile digest.
- Materialize SIP002 v2ray-plugin TLS host default; accept a single trailing SIP003 separator, classify recognized unsupported source options safely and keep manual/root restrictions.
- Reject incompatible composite plaintext DNS via TCP-only plugin role before network setup; explicit DoH remains supported.
- Provide specific safe conversion errors, all-unsupported aggregate reasons and skipped entry context on failed update.

## Unreleased — C02R.6 composite network and runtime lifecycle

- Validate composite DNS assignments against all proxy payload networks: plain DNS requires UDP, DoH requires TCP; endpoint transport is independent.
- Stop accepting attachments immediately after shared stop acknowledgement; CLI reports stop requested, not teardown completed.
- Keep composite cleanup progressing after output reader initialization/join failures, including expected TUN interface cleanup and safe failure diagnostics.

## Unreleased — C02R.7 endpoint-aware identity

- Import profiles sharing a provider label/protocol when their source endpoints differ. Endpoint changes now create a new identity; retained profiles preserve names through order, credential and transport changes.
- State v2 records endpoint-aware identity; reads v1 without rewriting, upgrades atomically on successful update. Old builds cannot read v2; no automatic downgrade.
- Report remaining duplicate identities using original entry indices and fixed safe reasons, without raw labels/endpoints/credentials.


## Unreleased — C02R.8 runtime teardown and check diagnostics

- Avoid waiting for completed backend jobs while retaining graceful termination and forced-stop fallback. Treat already absent AWG interfaces as cleaned only after successful state observation.
- Reuse the captured profile catalog for check, preserve shared-manager digest validation, and report opt-in independent runtime stage durations.
- Fail isolated checks on owned-runtime cleanup failure; preserve ordinary application exit codes and shared manager lifetime.


## Unreleased — C02R.9 diagnostic robustness

- Use one bounded nonblocking regular-file diagnostic reader for safe reasons, teardown timings and WG/AWG startup log tails; skip FIFOs, symlinks and other unsupported objects without changing runtime outcome.
- Report connectivity failure without assuming curl started; document that removing a subscription does not cancel an in-progress isolated group check using its captured managed catalog.

## Unreleased — C03 repository organization and CI architecture

- English public guides, agent/contributor documentation and consolidated current subject contracts; indexed historical C01/C02 evidence and native acceptance obligations.
- Independent static, regression and distribution workflows; retain the full rootless and Nix product suites, five Nix checks, installed smoke, public package/app and lock integrity.
- Split local engineering entrypoints, validate current Markdown links and acceptance references, preserve optional synthetic subscription benchmark with current state version.
- Engineering-only change: no product runtime, privilege, packaging dependency, configuration or native-readiness change.

## Unreleased — C04 check dashboard and persistent results

- Add Rich sequential check dashboard, compact/plain output, verbose diagnostics and explicit no-save checks.
- Store scoped VPN/ICMP last results with atomic resets and conditional incremental commits; cancel active checks without recording a false failure.
- Add offline grouped list, filters, summary and snapshot freshness; preserve legacy redirected TSV.
- Package Rich for the CLI only; extend existing regression CI with rootless state, PTY, render captures and timing fixtures. Independent review and native acceptance remain outstanding.

## Unreleased — C04R.1 review remediation

- Make shared admission lock and greeting cancellation interruptible; bind warm/cold runtime to expected kind and digest and keep cancellation scoped to owned resources.
- Restore existing bounded WG/AWG verbose/timing diagnostics, retain fixed critical cleanup warnings, and report actual failure codes when no concise reason is known. Cancel host ICMP using the same diagnostic child ownership boundary.
- Provide actual compact plain list/summary, VPN/ICMP labels, computed STALE explanations, semantic marker/counter colors, distinguishable monochrome/ASCII bars and compact final frames.
- Validate persisted result semantics; use SQLite native crash recovery without changing schema or journaling. Add rootless lifecycle, snapshot, crash and rendering fixtures and mixed-catalog comparison. Make CI comparison optional without branch-specific logic.

## Unreleased — C04R.2 CLI edge cases

- Track explicit check URLs from parsed options, including abbreviations and explicitly supplied default URLs; reject empty URL and ICMP conflicts before effects.
- Retain unavailable profile names without guessing a backend. Isolate bounded read/classification and expected composite parse failures; preserve collisions, symlink exclusion, later group checks and STALE semantics. TSV uses `unavailable` only for unavailable catalog entries.
- Preserve unclassified failures using the same check-state columns (v2 row constraint; v1 readable and atomically upgraded on write). No new backend, history or journal mode.
- Make long-name ASCII rendering safe; retain complete nested group paths and print a durable final summary if Live cannot fit essential outcomes. Publish isolated registry entries atomically without overwriting foreign entries, and clean up only the owned inode.
- Add strict encoding/PTY, snapshot, parsing, migration and ownership regressions; extend actual visual evidence without additional CI workflows.

## Unreleased — C04R.3 CLI ergonomics and unified dashboard

- Add consistent short CLI aliases, native argparse combinations for check/list, help and alias-aware shell completion. Preserve long forms and both explicit/implicit run application argv.
- Keep running, completed and interrupted dashboard composition unified: final Passed/Failed previews retain the last ten current outcomes without reloading saved results; cancelled active checks remain Unchecked. Show accurate hidden counts, frozen elapsed and safe short list hints.
- Use compact left-aligned counters, concise ICMP labels, no redundant VPN headings, one top row and adaptive left-aligned 160-cell interactive container. Preserve ASCII/monochrome, complete nested group names, redirected plain/TSV and native application/diagnostic output.
- Extend actual strict-encoder/PTY, visual and performance evidence. SQLite, runtime, cancellation and existing CI workflow architecture unchanged.

## Unreleased — C04R.4 final correctness and presentation refinement

- Reject invalid composite routing defaults and proxy dependency parse/shape/depth errors at their existing validation boundaries. Continue independent group checks without swallowing cancellation or unexpected runtime defects.
- Restore single-row grouped list headings when full names and statistics fit. Keep TTY padding and width cap with TERM=dumb plain fallback, preserving machine and native output.
- Retain distinguishing suffixes in long dashboard previews, align own safe warnings and sample geometry once per frame. Preserve unified dashboard, SQLite and native runtime contracts.
- Extend compiler, real PTY, rendering, capture and comparison evidence using the existing CI.

- Reject non-string composite DNS rule roles through the common compiler/privileged DNS contract, preserving the fixed invalid-rule diagnostic and continuing independent group checks. Add focused compiler and adjacent input-shape regressions; no UI, lifecycle, storage, privilege or routing changes.

## Unreleased — C05.0 forwarding GC prerequisite

- Snapshot exact tagged host forwarding rule handles before namespace inventory; do not delete newly published rules by re-enumerating reusable tags. Report failed inventories and unconfirmed deletions. Add deterministic rootless fixtures.
- Parallel VPN execution remains unimplemented pending native subnet allocation, namespace identity and shared-table lifecycle safety; no CLI/default or privilege changes. See roadmap implementation record.

- C05 continuation: repeatable explicit `check --target PATH` selects independent profiles/groups without changing historical positional path grammar; deduplicates before effects. VPN execution remains sequential pending native safety evidence.
