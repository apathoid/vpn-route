# Historical evidence

Historical plans and status reports retain their original wording and outcomes. Do not use a historical PASS as evidence for another SHA or interpret a past plan as current authorization.

| Phase | Evidence |
|---|---|
| C01 repository bootstrap | [Archived status](STATUS_HISTORY.md), including source archive checksum, original 153-test results, import/packaging scope and native limits |
| C02 subscriptions | [Original C02 plan](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md) and [archived status](STATUS_HISTORY.md): converter choice, all intermediate and failed checkpoints, R01–R59 remediation, measurements, reported real-feed data and remaining obligations |
| C02 merge | [Immutable baseline](https://github.com/apathoid/vpn-route/tree/b1bcec560ca71a3e0366331c7f3c06c106dea44f); [CI 47640248300](https://github.com/apathoid/vpn-route/actions/runs/47640248300), success for engineering checks only |
| Previous active plan | [At immutable baseline](https://github.com/apathoid/vpn-route/blob/b1bcec560ca71a3e0366331c7f3c06c106dea44f/docs/roadmap/IMPLEMENTATION_PLAN.md); outstanding work retained in current plan |
| C03 organization | [Authorized plan](C03_REPOSITORY_ORGANIZATION_AND_CI_ARCHITECTURE.md), [implementation record](C03_IMPLEMENTATION_RECORD.md) and [current status](STATUS.md) |
| C04 plan and remediations | [C04 plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md), [immutable merge STATUS](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md), [historical active plan](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/IMPLEMENTATION_PLAN.md) |
| C04 merge / C05 baseline | [PR #3](https://github.com/apathoid/vpn-route/pull/3), [merge SHA](https://github.com/apathoid/vpn-route/commit/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc); [Static](https://github.com/apathoid/vpn-route/actions/runs/47682555743), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47682555772), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47682556050) SUCCESS on that SHA. User-reported dashboard acceptance; inherited native obligations remain. |

The STATUS archive is byte-identical to baseline STATUS blob e8faff7b008c91cbe140e53126ccfffd8569fc33. Relative links in historical files may reflect their original context; consult the immutable baseline when needed. Their earlier pending wording is historical, not erased or retroactively converted into PASS.
