# Active implementation plan

## C05 — Parallel VPN Checks & Minimal Backend Lifecycle Coordination (C05.0 PARTIAL; proven native blocker)

- Working branch: `feature/parallel-checks`.
- C05.0 [implementation record](C05_IMPLEMENTATION_RECORD.md): vopono source-supported subnet and shared table lifecycle races block parallel VPN admission. Scoped GC correction and explicit-target selection implemented; R1 shell/selection tests and comparative native research checkpoint documented; Native Safety Gate blocked: a native concurrent create-only run actually assigned the same 10.200.1.1/24 to two distinct host interfaces, and owner SIGKILL retained native resources. Follow the detailed plan's stop condition; resolve native ownership before enabling affected execution.
- Implementation baseline: `e25fe42a4a73559064f70c3f5cc82338b4b2ecbc` (C04 merged in [PR #3](https://github.com/apathoid/vpn-route/pull/3)).
- Scope C05.0–C05.8 with continuation C05-A/B/C, acceptance C05-E01–C05-E75; [authorized detailed plan](C05_PARALLEL_VPN_CHECKS.md), [single acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md), [STATUS](STATUS.md).
- Continue from implementation checkpoint `8b3f15623151f1a86763a1b60bdb5043e3237712`. First compare guardian-based and explicit native lifecycle in controlled experiments; record decision before production integration. Do not implement a persistent resource registry, recovery engine, resource-aware scheduler, continual backend observer or upstream/local patch. Stop if no minimal safe solution. Native Safety Gate precedes parallel VPN admission; the authorized disposable CI VM is available, not a waiver of actual native safety evidence. Independent CLI target selection and verified local fixes may proceed.
- Parallelize existing isolated VPN and ICMP checks with invocation-local bounded processes. First investigate actual native concurrency, GC and namespace identity; extract a unified single-check contract, jointly design execution/cancellation and keep native runtime, CheckStore and C04 renderer responsibilities separate. Preserve backend-first, profile-agnostic, fail-closed, privilege and ordinary run contracts.
- Initial default 1; explicit --jobs/-j opt-in, shared remains sequential. Do not increase default without native evidence and separate user approval. No provider heuristics, global scheduler, permanent workers, new VPN backend, storage schema change or unrelated refactor. Select process lifetime model by evidence, not assumed optimization.
- Retain all prior applicable criteria and CI; rootless and native evidence remain distinct. No real privileged testing on unapproved host, no automatic PR/merge.

## Previous work

C04 merged in [PR #3](https://github.com/apathoid/vpn-route/pull/3); user reported acceptance of the dashboard. C04 implementation/remediation history and limitations are preserved in [original plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md), [immutable merge status](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md) and [previous active plan](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/IMPLEMENTATION_PLAN.md). Historical pending wording is not retroactive native acceptance.

C03 merged in [PR #2](https://github.com/apathoid/vpn-route/pull/2). See [C03 plan](C03_REPOSITORY_ORGANIZATION_AND_CI_ARCHITECTURE.md), [implementation record](C03_IMPLEMENTATION_RECORD.md), [C02 plan](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md) and [history](HISTORY.md). Previous plans are not current execution authority.

## Deferred work

Native backend/route/DNS/TTY/cleanup and subscription/REALITY acceptance, independent privileged boundary audit, coexistence with global VPN/NetworkManager, general runtime decomposition, additional architectures/protocols and release policy remain separate. Parallel shared checks, default jobs increase, and provider-aware scheduling are not authorized by C05. Preserve obligations in [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and product matrix.

## C05-R1 — Review remediation and native testbench

Baseline a96d977d6dd5f140c109cc5d807395fa9d94b162; C05R1-E01–E30 in matrix.
Independent explicit-target integration/completion and opt-in native VM implemented. C05-R2 research completed on 21846761d0596e9eb23b95331ff400b838ac93d6: guardian owner-loss residue reproduced; explicit native stop after client SIGKILL succeeded in its isolated test; native simultaneous create-only assigned duplicate subnet. Decision C: stop production C05; no safe minimal coordination proven. Full evidence in [R2 report](C05_R2_NATIVE_LIFECYCLE_RESEARCH.md) and STATUS.
Compare guardian and explicit native lifetime; no production coordination or
parallel executor until evidence and independent review. Native guest
authorization does not extend to host networking. See [guest instructions](../../nix/tests/README.md).
