# STATUS — C03R.1 final review candidate

## Current revision and product state

Master baseline: `b1bcec560ca71a3e0366331c7f3c06c106dea44f` (merge PR #1, C02 Proxy Subscription Management and runtime reliability). C01 and C02 are merged; native acceptance is not implied by merge. Product includes per-application VPN routing, shared/isolated and experimental composite profiles, manual proxy subscription management and C02R.1–R.9 remediation. Exact current contracts are in subject documents and the [product acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md).

## Engineering evidence

Observed on baseline only: [CI 47640248300](https://github.com/apathoid/vpn-route/actions/runs/47640248300), SUCCESS.
- [regression](https://github.com/apathoid/vpn-route/actions/runs/47640248300/job/146052755374): 270 tests, OK (32.568 s).
- [nix](https://github.com/apathoid/vpn-route/actions/runs/47640248300/job/146052755128): 270 tests, OK (41.699 s); locked package, module evaluation, smoke, public app/build, lock diff and actual packaged sing-box 1.14.4 schema/startup fixture and 454 URI workload PASS (421 unchanged, 33 unsupported on equivalent update).
- Results do not transfer to later SHAs. C03 planning changes are not implementation or acceptance evidence.

Verified C03 implementation candidate: `cb8517b68f87ccb6549cfa38f58895818b57ce9c`.
- [Static checks 47643719851](https://github.com/apathoid/vpn-route/actions/runs/47643719851): SUCCESS, 5 engineering fixtures and 36 Markdown files (two historical source exceptions).
- [Regression 47643719861](https://github.com/apathoid/vpn-route/actions/runs/47643719861): SUCCESS, 270/270 (32.731 s).
- [Distribution 47643719928](https://github.com/apathoid/vpn-route/actions/runs/47643719928): SUCCESS, five Nix checks, 270/270 (50.289 s), native packaged schema/workload, build/app/lock integrity. All 270 baseline IDs match in both environments without skips; all 54 protected blobs/modes unchanged.
- Local full aggregate and optional benchmark not separately executed: local checkout/Nix unavailable. All actual constituent rootless checks ran in CI. Full evidence, timings, intermediate failures and C03-E01–E22 executor assessment in the [implementation record](C03_IMPLEMENTATION_RECORD.md). This evidence-only update is distinct from the tested SHA; inspect its own CI separately.

The entire previous STATUS is retained byte-for-byte in [STATUS_HISTORY](STATUS_HISTORY.md) (baseline blob `e8faff7b008c91cbe140e53126ccfffd8569fc33`). Its earlier pending-checkpoint wording remains historical; the merge CI evidence above supersedes it only for the engineering properties actually checked.

Remediation baseline: `2c2e7fdae6457914555cf53d3e0e8d2c0e6c0576` (independent review: five PARTIAL criteria). C03R.1 diagnostic checkpoint `e4dd68da2c94d3e639511cc8487121f5f445a1ca`: [static](https://github.com/apathoid/vpn-route/actions/runs/47646491692), [regression](https://github.com/apathoid/vpn-route/actions/runs/47646491735), [distribution](https://github.com/apathoid/vpn-route/actions/runs/47646491670). Eight engineering tests and 270 product tests PASS; Nix mandatory checks and full aggregate PASS. Actual optional benchmark executed with package-selected sing-box 1.14.4: native validation PASS at 20/100/500/1000; five-by-200 catalog passed. Lock intact. See [implementation record](C03_IMPLEMENTATION_RECORD.md) for precise evidence and metrics. Temporary diagnostic steps removed; final normal CI completed on the implementation candidate below.

Verified normal C03R.1 implementation candidate: `44597c6c2406d1c2217d28c8a7edc0a61d463e59`.
- [Static checks 47647007387](https://github.com/apathoid/vpn-route/actions/runs/47647007387): SUCCESS, 8/8 engineering tests.
- [Regression 47647007294](https://github.com/apathoid/vpn-route/actions/runs/47647007294): SUCCESS, 270/270.
- [Distribution 47647007271](https://github.com/apathoid/vpn-route/actions/runs/47647007271): SUCCESS, 270/270 Nix regression, five Nix checks, native 454-URI workload, build/app/lock integrity. All six baseline/candidate product-test ID sets match, no skips. All 54 protected files and three workflow blobs/modes unchanged. C03R-E01–E10 assessed PASS by executor with inspection/execution distinctions in the implementation record. The evidence-only update has a distinct SHA; check its own CI separately.

## Open obligations and limits

Real NixOS/native VPN connectivity and egress, WireGuard/AWG/sing-box including REALITY, composite routing and DNS/DoH, real TTY/GUI, firewall failure and cleanup, actual privileges/independent security audit remain UNVERIFIED or PARTIAL in applicable scope (A09–A14, A25–A27, A30). Specific native AWG teardown timing/cause remains unverified. Rootless fixtures and actual packaged schema checks are not native tunnel acceptance. Preserve all detailed prior evidence, R01–R59 and unresolved obligations. Branch-protection read previously returned HTTP 403; required-check migration must be checked before merge if applicable.

## Current work

C03R.1 addresses independent review findings P1.1–P2.4 (R01–R07) on `feature/repository-organization`. Corrected documentation, validators and engineering fixtures; full aggregate and benchmark observed. Final normal CI and protected-file comparison completed on the candidate above. No runtime/dependency/privilege change and no master merge. Branch-protection migration, if applicable, must be resolved by maintainer before merge.

Next agreed action: final independent review and owner acceptance after verification; do not mark C03 accepted before review.
