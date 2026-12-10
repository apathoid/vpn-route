# Active implementation plan

## C06 — Lightweight composite routing (L0 planned; no production changes)

- Branch `feature/domain-based-routing`; research baseline `e25fe42a4a73559064f70c3f5cc82338b4b2ecbc`; direction-reset parent `2c9a02d6247f89e0536e817de78bb1c35e0cdc18`.
- [Active plan](C06_LIGHTWEIGHT_ROUTING.md) L0–L4, [single acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md) C06L-E01–E20, [native procedures](NATIVE_ACCEPTANCE.md).
- [Historical strict publication plan](C06_DOMAIN_BASED_COMPOSITE_ROUTING.md) and [research evidence](C06_ARCHITECTURE_CHECKPOINT.md) superseded for execution, not erased. No further dnsdist work or own DNS subsystem.
- L0: compact comparison of explicit static direct via existing WAN, startup exact-name namespace DNS snapshots, and conditional native dnsmasq+nftset+PBR. Select minimal viable approach after actual source/egress/guard and host permission tests; no new architecture by speculation. Separately approve native test environment; review selected design and exact user-visible domain semantics before production effects. No broad WAN permissions, new sudo, upstream patch, or automatic fallback.
- C05 remains separate/blocked; do not introduce parallel admission. Preserve existing static/VPN-only contracts, backend-first/profile-agnostic, native TTY, fail-closed known destinations. See [STATUS](STATUS.md).

## Previous work and evidence

C01–C04 merged. C04 and remediations are historical: [immutable previous active plan](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/IMPLEMENTATION_PLAN.md), [C04 detailed plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md), [history](HISTORY.md). C03/C02 plans and evidence retained. Previous plans are not execution authority.

## Deferred work

Native backend/route/DNS/TTY/cleanup and subscription/REALITY acceptance, independent privileged audit, coexistence with global VPN/NetworkManager, runtime decomposition, additional architectures/protocols and release policy remain separate. Preserve obligations in [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and matrix. No merge authorized.
