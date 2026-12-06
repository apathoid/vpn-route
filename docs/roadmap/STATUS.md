# STATUS — C05.0 partial (native concurrency blocker)

## Current revision and product state

C01–C04 merged. C04 merge / C05 implementation baseline: [`e25fe42a4a73559064f70c3f5cc82338b4b2ecbc`](https://github.com/apathoid/vpn-route/commit/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc), [PR #3](https://github.com/apathoid/vpn-route/pull/3). The user reported acceptance of C04 dashboard in the project discussion; this is not a claim that all inherited native scenarios or formal independent audits were completed. Original C04 pending wording and detailed intermediate/final evidence remain available in the [immutable merge STATUS](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md), indexed in [HISTORY](HISTORY.md).

Active work: C05 — Parallel VPN Checks, branch `feature/parallel-checks`, scope C05.0–C05.8, C05-E01–E50. See [active plan](IMPLEMENTATION_PLAN.md), [detailed plan](C05_PARALLEL_VPN_CHECKS.md) and [matrix](../../tests/ACCEPTANCE_MATRIX.md). C05.0 partial: native source investigation found subnet allocation and shared native table lifetime races; local forwarding GC correction with seven new rootless fixtures. No parallel admission, CLI/UI or worker implementation. See [C05 implementation record](C05_IMPLEMENTATION_RECORD.md) and [baseline test IDs](C05_BASELINE_TEST_IDS.txt). E01/E05 PARTIAL; remaining C05 criteria UNVERIFIED. No native runs or comparative C05 benchmark.

## Observed engineering evidence

Checked master at the baseline above and the three push workflow conclusions for that exact SHA: [Static checks 47682555743](https://github.com/apathoid/vpn-route/actions/runs/47682555743), [Regression 47682555772](https://github.com/apathoid/vpn-route/actions/runs/47682555772), [Distribution 47682556050](https://github.com/apathoid/vpn-route/actions/runs/47682556050), all SUCCESS. Both baseline and planning HEAD have 357/357 PASS with identical 357 unique IDs. Planning HEAD 10648bb54293315a5872607cb1e70c8655aad0a4: [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47703598191), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47703598249), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47703598231), all SUCCESS. Targeted local extracted-function fixture: original 3/7, revised 7/7; no full checkout or Nix available locally. Candidate exact-SHA CI must be inspected separately. See C05 implementation record for source refs and limitations.

Source-supported blockers: vopono 1.0.1 admits up to eight connections per UID, 32 total; concurrent setup can select the same host subnet and native teardown can delete shared NAT/bridge tables during another setup. Existing namespace reuse is not exclusive allocation. No native reproduction or leak claim. C05 GC ordering fixed in existing privileged boundary only; native shared resource and name ownership unresolved. Sequential behavior remains unchanged; no parallel admission. 

## Open obligations

Inherited real NixOS/native connectivity/egress, WG/AWG/sing-box (REALITY included), composite route/DNS/DoH, TTY/GUI, firewall failure/cleanup, actual privileges and independent security audit remain UNVERIFIED/PARTIAL as applicable (A09–A14, A25–A27, A30); native AWG teardown, active global VPN/NetworkManager coexistence and crash/reload remain open. See [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and the immutable C04 STATUS. Preserve C01–C04 test IDs, R01–R59 and all remediation evidence. New C05-E45–E48 require authorized native testing/user approval; rootless fixtures do not prove packet-level safety. No new privileged testing authorized by planning.

## Next action

Review C05.0 partial changes and source evidence. Resolve native ownership and concurrency blockers at the backend boundary, with explicit scope agreement and controlled native testing; then proceed with C05.1/2 and remaining implementation, benchmark and exact candidate evidence. No merge or default increase yet.
