# STATUS — C03 review candidate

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

## Open obligations and limits

Real NixOS/native VPN connectivity and egress, WireGuard/AWG/sing-box including REALITY, composite routing and DNS/DoH, real TTY/GUI, firewall failure and cleanup, actual privileges/independent security audit remain UNVERIFIED or PARTIAL in applicable scope (A09–A14, A25–A27, A30). Specific native AWG teardown timing/cause remains unverified. Rootless fixtures and actual packaged schema checks are not native tunnel acceptance. Preserve all detailed prior evidence, R01–R59 and unresolved obligations. Branch-protection read previously returned HTTP 403; required-check migration must be checked before merge if applicable.

## Current work

C03.0–C03.8 implementation candidate is available on `feature/repository-organization`. See [active plan](IMPLEMENTATION_PLAN.md) and [authorized plan](C03_REPOSITORY_ORGANIZATION_AND_CI_ARCHITECTURE.md). All engineering criteria assessed by executor; independent review and owner acceptance pending. No runtime/dependency/privilege change and no master merge. Branch-protection migration, if applicable, must be resolved by maintainer before merge.

Next agreed action: independent review of the branch against baseline, including semantic preservation, engineering checks and outstanding obligations; do not mark C03 accepted before review.
