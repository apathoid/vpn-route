# STATUS — C05.0 partial (native concurrency blocker)

## Current revision and product state

C01–C04 merged. C04 merge / C05 implementation baseline: [`e25fe42a4a73559064f70c3f5cc82338b4b2ecbc`](https://github.com/apathoid/vpn-route/commit/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc), [PR #3](https://github.com/apathoid/vpn-route/pull/3). The user reported acceptance of C04 dashboard in the project discussion; this is not a claim that all inherited native scenarios or formal independent audits were completed. Original C04 pending wording and detailed intermediate/final evidence remain available in the [immutable merge STATUS](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md), indexed in [HISTORY](HISTORY.md).

Active work: C05 — Parallel VPN Checks, branch `feature/parallel-checks`, scope C05.0–C05.8 with continuation C05-A/B/C, C05-E01–E75. See [active plan](IMPLEMENTATION_PLAN.md), [detailed plan](C05_PARALLEL_VPN_CHECKS.md) and [matrix](../../tests/ACCEPTANCE_MATRIX.md). C05.0 partial: native source investigation found subnet allocation and shared native table lifetime races; local forwarding GC correction with seven new rootless fixtures. Explicit target selection exists; no parallel admission or worker implementation. See [C05 implementation record](C05_IMPLEMENTATION_RECORD.md) and [baseline test IDs](C05_BASELINE_TEST_IDS.txt). E01/E05 PARTIAL; remaining C05 criteria including E51–E75 UNVERIFIED. First guest run failed before guardian readiness; no successful native lifecycle or comparative C05 benchmark.

## Observed engineering evidence

Checked master at the baseline above and the three push workflow conclusions for that exact SHA: [Static checks 47682555743](https://github.com/apathoid/vpn-route/actions/runs/47682555743), [Regression 47682555772](https://github.com/apathoid/vpn-route/actions/runs/47682555772), [Distribution 47682556050](https://github.com/apathoid/vpn-route/actions/runs/47682556050), all SUCCESS. Both baseline and planning HEAD have 357/357 PASS with identical 357 unique IDs. Planning HEAD 10648bb54293315a5872607cb1e70c8655aad0a4: [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47703598191), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47703598249), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47703598231), all SUCCESS. Targeted local extracted-function fixture: original 3/7, revised 7/7; no full checkout or Nix available locally. Candidate exact-SHA CI must be inspected separately. See C05 implementation record for source refs and limitations.

Source-supported blockers: vopono 1.0.1 admits up to eight connections per UID, 32 total; concurrent setup can select the same host subnet and native teardown can delete shared NAT/bridge tables during another setup. Existing namespace reuse is not exclusive allocation. No native reproduction or leak claim. C05 GC ordering fixed in existing privileged boundary only; native shared resource and name ownership unresolved. Sequential behavior remains unchanged; no parallel admission. 

## Open obligations

Inherited real NixOS/native connectivity/egress, WG/AWG/sing-box (REALITY included), composite route/DNS/DoH, TTY/GUI, firewall failure/cleanup, actual privileges and independent security audit remain UNVERIFIED/PARTIAL as applicable (A09–A14, A25–A27, A30); native AWG teardown, active global VPN/NetworkManager coexistence and crash/reload remain open. See [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and the immutable C04 STATUS. Preserve C01–C04 test IDs, R01–R59 and all remediation evidence. New C05-E45–E48 require authorized native testing/user approval; rootless fixtures do not prove packet-level safety. No new privileged testing authorized by planning.

## C05-A.0 continuation checkpoint

Comparative source analysis is recorded in [implementation record](C05_IMPLEMENTATION_RECORD.md); neither existing guardian coordination nor explicit persistent native lifecycle has a proven safe narrow startup/teardown/owner-loss contract. No production runtime change, no parallel admission. Native Safety Gate BLOCKED/UNVERIFIED; native procedures added to the guide. Checkpoint and updated planning latest CI all three SUCCESS, regression 364/364 on both, including seven GC regressions. Earlier reported retry timeout cause not established. Independent repeatable explicit target selection implemented; a96d977d6dd5f140c109cc5d807395fa9d94b162 had 372/372 tests and all three workflows SUCCESS (48611835775, 48611835605, 48611835761). E01/E05/E52/E71 PARTIAL; E51/E75 source/diff evidence only pending review; other criteria UNVERIFIED. No comparative benchmark or native packet evidence.

## Next action

Planning continuation authorized on top of implementation checkpoint `8b3f15623151f1a86763a1b60bdb5043e3237712`; no runtime changes or new test evidence from planning. Follow C05-A.0 in the detailed plan: compare existing guardian and native explicit lifecycle before selecting a production solution. Record decision or blocker; reject any approach requiring persistent resource registry/recovery engine/resource-aware scheduling/continual native observation, local/upstream patches or new authority. Native Safety Gate is mandatory before exposing parallel VPN; if no approved environment or minimal safe approach, retain PARTIAL/UNVERIFIED and report. Verify exact checkpoint CI including reported regression retry; preserve baseline and GC tests. Independent CLI selection work may proceed. Then, only as supported, finish C05.1–8, benchmark and exact candidate evidence. No merge or default increase yet.

## C05-R1 current checkpoint

Authorized disposable NixOS VM only; no privileged networking on the host. C06
test-only guest/workflow patterns reused from `8c1b2b2fbafe185614dcf5383ef8347b7b7221cb`; no C06 product changes.
C05-R1 baseline IDs recorded (372), integration and completion fixtures added,
opt-in native-c05 and manual guest implemented. On eebbc10cebb34ca9a1fc8b2eb552e24beb124006, standard CI 3/3 SUCCESS and regression 379/379 with all 372 baseline IDs. Native VM 49594631446 booted and ran production vopono 1.0.1, but N05-01 failed on native lock directory EACCES. Second guest run 49598007794 (550f08025e15a26904446a8e03193f645035ba08) eliminated EACCES, reached tunnel-ready but HTTP timed out (exit 28); namespace observed after wrapper exit then absent. 379/379 regression again. Guest has two active default interfaces; pin c05-host using native user config and capture live WG counters/guard. Candidate native evidence pending. Initial probe covers selected N05 and
B1 cases plus active-run and shared lifecycle; B2 None/composite and B3–B4, conditional concurrency and failure experiments
remain open. Native Safety Gate BLOCKED; no production lifecycle or parallel
executor changes. Next action: run native-c05 on KVM, inspect observations and
failures, then extend only justified scenarios. See nix/tests/README.md.
