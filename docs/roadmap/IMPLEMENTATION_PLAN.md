# Active implementation plan

## C03 — Repository Organization & CI Architecture (REVIEW CANDIDATE — NOT ACCEPTED)

- Branch: `feature/repository-organization`
- Implementation baseline: `b1bcec560ca71a3e0366331c7f3c06c106dea44f` (C02 merged into master)
- Scope: C03.0–C03.8; engineering acceptance C03-E01–C03-E22.
- Authorized detailed plan: [C03](C03_REPOSITORY_ORGANIZATION_AND_CI_ARCHITECTURE.md).
- Current state and evidence: [STATUS](STATUS.md) and [implementation record](C03_IMPLEMENTATION_RECORD.md).
- Implementation candidate: `cb8517b68f87ccb6549cfa38f58895818b57ce9c`; all three CI workflows successful on that SHA. Independent review and owner acceptance pending.
- Sole product acceptance matrix: [A01–A30](../../tests/ACCEPTANCE_MATRIX.md).

C03 reorganizes documentation and engineering checks without changing product behavior. Prior C01/C02 product requirements and open native acceptance obligations remain in force. [C02 plan](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md) and [baseline active plan](https://github.com/apathoid/vpn-route/blob/b1bcec560ca71a3e0366331c7f3c06c106dea44f/docs/roadmap/IMPLEMENTATION_PLAN.md) are historical, not new execution authorization.

## Deferred work (not authorized by C03)

Real native backend/route/DNS/TTY/cleanup and subscription/REALITY acceptance, independent privileged boundary audit, compatibility investigation with active global VPN/NetworkManager, and any runtime decomposition, additional architectures/protocols, migration or release policy require separate agreement. Preserve the outstanding obligations described in the [historical status](STATUS_HISTORY.md) and matrix; C03 will establish native acceptance navigation without executing real privileged VPN scenarios.
