# Active implementation plan

## C06 — Native multi-VPN and domain routing (L0 PASS (feasibility); L1 PARTIAL)

- Branch feature/domain-based-routing, baseline/master e25fe42a4a73559064f70c3f5cc82338b4b2ecbc, starting planning HEAD 1b552f665299833e2b9181e407e28cfcb2a85901.
- [Active plan](C06_LIGHTWEIGHT_ROUTING.md) L0–L8, [single acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md) C06L-E01–E65 and [native procedures](NATIVE_ACCEPTANCE.md) N06L-01–40. N real VPNs and explicit Host; public-domain Dynamic Direct mandatory, independent DNS, no automatic fallback or strict domain identity guarantee.
- L0 checkpoint A: actual native paths, source, guard, conntrack, host trust boundary and DNS privileges. Disposable VM approved; WG/AWG feasibility PASS (manual and native CI), all seven pairwise tunnel modes PASS in native CI, three simultaneous sing-box, integrated WG/Direct native DNS, active-flow and bounded DNS privileges PASS in feasibility tests; user accepted scoped host delegation on 2026-12-15. Final scoped-host and default-link/route-loss tests PASS with the native dummy route seed on 165be7f38c9ab9dfa24b851b1214a12e84ab715d. Checkpoint A architecture selection complete; continue L1–L8 with actual product B/C/D gates. The active plan now contains the executor handoff and stage-specific source/acceptance obligations. L1 generalize policy, captured manifest/root validation and DNS contract; partial pure contract work only. L2 static multi-VPN, L3 Static Host (B), L4 DNS nftset/PBR, L5 final guard/SNAT (C), L6 Dynamic Direct (D), L7 lifecycle/CLI, L8 acceptance/performance/docs.
- [Historical strict publication plan](C06_DOMAIN_BASED_COMPOSITE_ROUTING.md) and [research evidence](C06_ARCHITECTURE_CHECKPOINT.md) superseded for execution, not erased. No dnsdist/custom DNS/routing subsystem, new sudo or global host policy. C05 separate. Existing executable legacy shape and fail-closed guard retained until native paths verified. See [STATUS](STATUS.md).

## Previous work and evidence

C01–C04 merged. C04 and remediations are historical: [immutable previous active plan](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/IMPLEMENTATION_PLAN.md), [C04 detailed plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md), [history](HISTORY.md). C03/C02 plans and evidence retained. Previous plans are not execution authority.

## Deferred work

Native backend/route/DNS/TTY/cleanup and subscription/REALITY acceptance, independent privileged audit, coexistence with global VPN/NetworkManager, runtime decomposition, additional architectures/protocols and release policy remain separate. Preserve obligations in [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and matrix. No merge authorized.
