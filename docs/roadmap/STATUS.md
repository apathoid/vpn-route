# STATUS — C04 implementation candidate (NOT ACCEPTED)

## Current revision and product state

C01–C03 merged. C04 implementation baseline: `2516cf54e96e4dccbaa4d8e0e700398acd165f81` ([PR #2](https://github.com/apathoid/vpn-route/pull/2), Repository Organization & CI Architecture). C04 branch: `feature/check-dashboard`. C04.0–C04.13 implementation candidate committed; independent review and complete final evidence pending. See [active plan](IMPLEMENTATION_PLAN.md) and [detailed C04 plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md). Check presentation, persistence, offline list, cancellation integration and CLI packaging are implemented in the branch. Do not claim C04 acceptance or transfer historical PASS to a new SHA.

## Engineering evidence

Observed on merge baseline: [Static checks 47652576618](https://github.com/apathoid/vpn-route/actions/runs/47652576618), [Regression 47652576558](https://github.com/apathoid/vpn-route/actions/runs/47652576558), [Distribution 47652576550](https://github.com/apathoid/vpn-route/actions/runs/47652576550) all SUCCESS (workflow conclusions checked; exact job counts not reverified here). Planning commit CI is separate. No local execution or native tests performed by planner.

Previous C03 review checkpoint evidence preserved in [implementation record](C03_IMPLEMENTATION_RECORD.md) and [exact prior STATUS](https://github.com/apathoid/vpn-route/blob/2516cf54e96e4dccbaa4d8e0e700398acd165f81/docs/roadmap/STATUS.md). [STATUS history](STATUS_HISTORY.md) and [history](HISTORY.md) retained.

Implementation evidence: [Regression](https://github.com/apathoid/vpn-route/actions/runs/47656033620) and [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47656033659) succeeded on `133206c70b0f1655b10b3fe31df179a9ced699bd`, including new state and actual rootless PTY fixtures. Subsequent visual/timing and documentation changes require their own CI. Do not transfer these results to a later SHA. Actual native VPN tests have not been performed.

## Open obligations and limits

Real NixOS/native VPN connectivity and egress, WireGuard/AWG/sing-box including REALITY, composite routing/DNS/DoH, real TTY/GUI, firewall failure and cleanup, actual privileges/independent security audit remain UNVERIFIED or PARTIAL in applicable scope (A09–A14, A25–A27, A30). Native AWG teardown timing/cause remains unverified. Rootless fixtures and packaged schema checks are not native tunnel acceptance. Preserve prior R01–R59 evidence and obligations. Branch-protection read previously unavailable; do not modify protection.

## Next action

Verify latest CI, inspect actual UI and comparative timing artifacts, assess every C04 delivery criterion and submit independent review. No automatic acceptance or merge.
