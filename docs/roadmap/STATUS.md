# STATUS — C05 planning (implementation not started)

## Current revision and product state

C01–C04 merged. C04 merge / C05 implementation baseline: [`e25fe42a4a73559064f70c3f5cc82338b4b2ecbc`](https://github.com/apathoid/vpn-route/commit/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc), [PR #3](https://github.com/apathoid/vpn-route/pull/3). The user reported acceptance of C04 dashboard in the project discussion; this is not a claim that all inherited native scenarios or formal independent audits were completed. Original C04 pending wording and detailed intermediate/final evidence remain available in the [immutable merge STATUS](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md), indexed in [HISTORY](HISTORY.md).

Active work: C05 — Parallel VPN Checks, branch `feature/parallel-checks`, scope C05.0–C05.8, C05-E01–E50. See [active plan](IMPLEMENTATION_PLAN.md), [detailed plan](C05_PARALLEL_VPN_CHECKS.md) and [matrix](../../tests/ACCEPTANCE_MATRIX.md). Planning only: no implementation changes, native runs or benchmark results. All C05 criteria initially UNVERIFIED.

## Observed engineering evidence

Checked master at the baseline above and the three push workflow conclusions for that exact SHA: [Static checks 47682555743](https://github.com/apathoid/vpn-route/actions/runs/47682555743), [Regression 47682555772](https://github.com/apathoid/vpn-route/actions/runs/47682555772), [Distribution 47682556050](https://github.com/apathoid/vpn-route/actions/runs/47682556050), all SUCCESS. Exact baseline test count/IDs must be checked by executor; prior verified C04R.4 DNS implementation `eeb55d1d7e9fc0f27b0d2c52e290bb477ad7483b` had 357/357 and all three workflows successful, not automatically the test count at merge. See immutable merge STATUS for historical captures/benchmark/evidence. Planning HEAD CI is separate; verify it before implementation.

Architecture review (source-supported, not native reproduction): gc_stale takes namespace inventory before rule inventory, allowing stale classification of concurrent live rules; name allocation uses 24-bit random identifier with root template constraints; runtime uses process-wide umask/signals and guardian owner PID. Investigate exact vopono creation/reuse, cross-invocation allocation/GC/teardown safety, and remote peer identity interference before parallel VPN admission. No native concurrency capability or cleanup guarantee established by planner. Proposed process-per-check is the initial minimal candidate; reuse only on evidence. Default remains 1 pending native evidence and separate user decision.

## Open obligations

Inherited real NixOS/native connectivity/egress, WG/AWG/sing-box (REALITY included), composite route/DNS/DoH, TTY/GUI, firewall failure/cleanup, actual privileges and independent security audit remain UNVERIFIED/PARTIAL as applicable (A09–A14, A25–A27, A30); native AWG teardown, active global VPN/NetworkManager coexistence and crash/reload remain open. See [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and the immutable C04 STATUS. Preserve C01–C04 test IDs, R01–R59 and all remediation evidence. New C05-E45–E48 require authorized native testing/user approval; rootless fixtures do not prove packet-level safety. No new privileged testing authorized by planning.

## Next action

Executor verifies exact planning HEAD and CI, records baseline IDs, reads normative docs, completes C05.0 ownership/native-source research, selects minimal process model and defines C05.1/2 execution/cancellation boundary together. Implement scoped changes and tests, then report exact candidate evidence for independent review. No merge or default increase yet.
