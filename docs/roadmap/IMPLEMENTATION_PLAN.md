# Active implementation plan

## C06 — Domain-based Composite VPN Routing (PLANNING; C06.0 ONLY BEFORE CHECKPOINT)

- Branch: `feature/domain-based-routing`; research baseline: `e25fe42a4a73559064f70c3f5cc82338b4b2ecbc` (C04 merged).
- Authorized detailed plan: [C06](C06_DOMAIN_BASED_COMPOSITE_ROUTING.md). Scope C06.0–C06.8; [acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md) C06-E01–E56; [native procedures](NATIVE_ACCEPTANCE.md) N06-01–08.
- First complete C06.0A–D: compare native DNS/routing mechanisms and trust/lifecycle boundaries; obtain independent architecture approval before production work. No implementation gate built into runtime. No upstream patch or new sudo authority. No privileged native test on unapproved host.
- C05 remains separate and blocked at C05.0 PARTIAL (see [C05 status](https://github.com/apathoid/vpn-route/blob/8b3f15623151f1a86763a1b60bdb5043e3237712/docs/roadmap/STATUS.md)). Research is independent; confirm production baseline/integration order at checkpoint. No parallel admission or implied C05 acceptance.
- Preserve prior obligations, backend-first/profile-agnostic, native TTY and fail-closed. Current state: [STATUS](STATUS.md).

## Previous work and evidence

C01–C04 merged. C04 and remediations are historical: [immutable previous active plan](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/IMPLEMENTATION_PLAN.md), [C04 detailed plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md), [history](HISTORY.md). C03/C02 plans and evidence retained. Previous plans are not execution authority.

## Deferred work

Native backend/route/DNS/TTY/cleanup and subscription/REALITY acceptance, independent privileged audit, coexistence with global VPN/NetworkManager, runtime decomposition, additional architectures/protocols and release policy remain separate. Preserve obligations in [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and matrix. No merge authorized.
