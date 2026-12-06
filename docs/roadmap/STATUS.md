# STATUS — C04 implementation candidate (NOT ACCEPTED)

## Current revision and product state

C01–C03 merged. C04 implementation baseline: `2516cf54e96e4dccbaa4d8e0e700398acd165f81` ([PR #2](https://github.com/apathoid/vpn-route/pull/2), Repository Organization & CI Architecture). C04 branch: `feature/check-dashboard`. C04.0–C04.13 implementation candidate committed; independent review and complete final evidence pending. See [active plan](IMPLEMENTATION_PLAN.md) and [detailed C04 plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md). Check presentation, persistence, offline list, cancellation integration and CLI packaging are implemented in the branch. Do not claim C04 acceptance or transfer historical PASS to a new SHA.

## Engineering evidence

Observed on merge baseline: [Static checks 47652576618](https://github.com/apathoid/vpn-route/actions/runs/47652576618), [Regression 47652576558](https://github.com/apathoid/vpn-route/actions/runs/47652576558), [Distribution 47652576550](https://github.com/apathoid/vpn-route/actions/runs/47652576550) all SUCCESS (workflow conclusions checked; exact job counts not reverified here). Planning commit CI is separate. No local execution or native tests performed by planner.

Previous C03 review checkpoint evidence preserved in [implementation record](C03_IMPLEMENTATION_RECORD.md) and [exact prior STATUS](https://github.com/apathoid/vpn-route/blob/2516cf54e96e4dccbaa4d8e0e700398acd165f81/docs/roadmap/STATUS.md). [STATUS history](STATUS_HISTORY.md) and [history](HISTORY.md) retained.

Implementation evidence: [Regression](https://github.com/apathoid/vpn-route/actions/runs/47656033620) and [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47656033659) succeeded on `133206c70b0f1655b10b3fe31df179a9ced699bd`, including new state and actual rootless PTY fixtures. Subsequent evidence on `5f6fd2015cdeb8ea519e5a1ecf4c0930a6b14c25`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47656610170) and [Regression](https://github.com/apathoid/vpn-route/actions/runs/47656610207) succeeded, 285/285 tests in 36.964 s. Baseline 270/270 in 33.265 s; all 270 baseline test IDs retained, 15 added. [Actual SVG/text captures and timing JSON](https://github.com/apathoid/vpn-route/actions/runs/47656610207/artifacts/15990826787) contain 30 files. Same-run synthetic WireGuard catalog, mocked network (milliseconds): at 420 profiles legacy TSV baseline/candidate 39.825/40.661, check 70.316/648.480 (no-save 119.099); at 1200 TSV 111.950/115.476, check 197.273/1898.306 (no-save 394.992). Added persistence costs about 1.25 ms/profile at 1200 relative to no-save in this single run. Not a real VPN latency benchmark. Distribution was not yet complete when the visual alignment corrections were committed at `908b448a0ac92fb8ea1cd32b46c889e3332e52a3`. Do not transfer PASS or visual captures to later SHAs. Latest CI and regenerated captures must be checked separately. Actual native VPN tests have not been performed.

## Open obligations and limits

Real NixOS/native VPN connectivity and egress, WireGuard/AWG/sing-box including REALITY, composite routing/DNS/DoH, real TTY/GUI, firewall failure and cleanup, actual privileges/independent security audit remain UNVERIFIED or PARTIAL in applicable scope (A09–A14, A25–A27, A30). Native AWG teardown timing/cause remains unverified. Rootless fixtures and packaged schema checks are not native tunnel acceptance. Preserve prior R01–R59 evidence and obligations. Branch-protection read previously unavailable; do not modify protection.

## C04 delivery evidence boundaries

- E01–E15: actual Rich renderers, 5 terminal sizes, single/group/compact/plain/final and error/no-save captures, actual foreground Ctrl+C/TERM/resize tests with rootless synthetic guardian. Final visual alignment changes require fresh captures and independent comparison. Extreme terminals, all monochrome/ASCII cases and every fault phase are not exhaustively demonstrated.
- E16–E25: rootless SQLite and cancellation tests including first-writer races, overlapping/disjoint keys, atomic reset, permissions, corrupt storage, no-save and write failure. No native cancellation/security claim.
- E26–E36: rootless freshness, offline filters, legacy TSV, existing subscription/composite snapshots and completion regressions. Independent review of all VPN/ICMP/composite freshness and selection edge cases remains open.
- E37–E40: original three CI workflows retained; Rich packaged only for unprivileged CLI; actual comparative benchmark and render captures exist. Mixed/composite benchmark and render-refresh cost measurement not yet evidenced; complete exact-HEAD Distribution and independent criterion-by-criterion verification remain outstanding. C04 is not accepted.

## Next action

Verify latest CI, inspect actual UI and comparative timing artifacts, assess every C04 delivery criterion and submit independent review. No automatic acceptance or merge.
