# STATUS — C06.0 PARTIAL / BLOCKED (not implemented)

## Current revision and product state

C01–C04 merged; C04 dashboard user acceptance reported in project discussion, not a claim of full inherited native acceptance. Research baseline `e25fe42a4a73559064f70c3f5cc82338b4b2ecbc` (master / C04 merge). Branch `feature/domain-based-routing`. [C06 detailed plan](C06_DOMAIN_BASED_COMPOSITE_ROUTING.md), [active plan](IMPLEMENTATION_PLAN.md), [matrix](../../tests/ACCEPTANCE_MATRIX.md). Scope C06.0–C06.8; all C06-E01–56 and N06-01–08 UNVERIFIED. Inspected planning HEAD 44529fd1ab3bc39cc5b461e67db02f085dde16c0. [Architecture checkpoint](C06_ARCHITECTURE_CHECKPOINT.md) records source findings, exact baseline CI, alternatives, proposed contract and blocked native procedures. No runtime changes or privileged experiments.

C05 separate: [status at 8b3f15623151](https://github.com/apathoid/vpn-route/blob/8b3f15623151f1a86763a1b60bdb5043e3237712/docs/roadmap/STATUS.md) reports C05.0 PARTIAL, native subnet allocation/shared table lifetime blockers, no parallel admission. C06 research based on master, not unmerged C05. Confirm production baseline and integration order at checkpoint; do not imply parallel safety.

## Engineering evidence and outstanding obligations

Previous exact baseline evidence: [immutable C04 STATUS](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md), [C05 implementation record](https://github.com/apathoid/vpn-route/blob/8b3f15623151f1a86763a1b60bdb5043e3237712/docs/roadmap/C05_IMPLEMENTATION_RECORD.md) reports 357/357 baseline tests and three successful push workflows on research baseline; not fresh candidate evidence. Preserve all prior test IDs and R01–R59/remediation evidence, [history](HISTORY.md). Inherited native VPN/route/DNS/DoH, REALITY, actual privilege, IPv6/egress, TTY/GUI, lifecycle/cleanup, AWG timing, global VPN coexistence and independent privileged audit obligations remain UNVERIFIED/PARTIAL. No transfer of historical PASS to new SHA.

Inspected baseline and planning CI logs: both 357/357 PASS, identical test IDs; planning Static 48575056460, Regression 48575056203, Distribution 48575056248 SUCCESS. New documentation commit CI not yet verified. Source-confirmed blocker: dnsmasq 2.93 nftset update failure does not gate DNS response; ordinary TCP child update has no ACK and cache hits cannot be relied on to repair failed insertion. Native-only nftset rejected for strict publication contract. Preferred research candidate /32 + guard + bounded response gate retaining dnsmasq, conditional on proving native source/guard behavior and no simpler supported frontend. Alias/hint scope, internal DNS listeners, actual privileges, failure injection, resource limits and native acceptance remain unresolved. No production mechanism approved.

## Next action

STOP at C06.0. Independent architecture review and separately authorized native environment required; resolve blockers in checkpoint before any C06.1–C06.8 changes. Proposed production baseline is current master research baseline plus C06 documentation, subject to reassessment if C05/master changes and reviewer agreement. No PR, merge or privilege expansion authorized.
