# STATUS — C04 planning handoff

## Current revision and product state

C01–C03 merged. C04 implementation baseline: `2516cf54e96e4dccbaa4d8e0e700398acd165f81` ([PR #2](https://github.com/apathoid/vpn-route/pull/2), Repository Organization & CI Architecture). C04 branch: `feature/check-dashboard`. C04.0–C04.13 authorized; implementation not started. See [active plan](IMPLEMENTATION_PLAN.md) and [detailed C04 plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md). This is documentation-only planning; no product behavior or dependencies changed. Do not claim C04 acceptance or transfer historical PASS to a new SHA.

## Engineering evidence

Observed on merge baseline: [Static checks 47652576618](https://github.com/apathoid/vpn-route/actions/runs/47652576618), [Regression 47652576558](https://github.com/apathoid/vpn-route/actions/runs/47652576558), [Distribution 47652576550](https://github.com/apathoid/vpn-route/actions/runs/47652576550) all SUCCESS (workflow conclusions checked; exact job counts not reverified here). Planning commit CI is separate. No local execution or native tests performed by planner.

Previous C03 review checkpoint evidence preserved in [implementation record](C03_IMPLEMENTATION_RECORD.md) and [exact prior STATUS](https://github.com/apathoid/vpn-route/blob/2516cf54e96e4dccbaa4d8e0e700398acd165f81/docs/roadmap/STATUS.md). [STATUS history](STATUS_HISTORY.md) and [history](HISTORY.md) retained.

## Open obligations and limits

Real NixOS/native VPN connectivity and egress, WireGuard/AWG/sing-box including REALITY, composite routing/DNS/DoH, real TTY/GUI, firewall failure and cleanup, actual privileges/independent security audit remain UNVERIFIED or PARTIAL in applicable scope (A09–A14, A25–A27, A30). Native AWG teardown timing/cause remains unverified. Rootless fixtures and packaged schema checks are not native tunnel acceptance. Preserve prior R01–R59 evidence and obligations. Branch-protection read previously unavailable; do not modify protection.

## Next action

Executor starts C04 from this planning branch, verifies exact baseline and tests, implements agreed scope and visual contract, updates subject docs and product acceptance matrix only when implemented, records actual results and submits independent review. No automatic acceptance or merge.
