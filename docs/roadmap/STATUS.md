# STATUS — C06 planning (not implemented)

## Current revision and product state

C01–C04 merged; C04 dashboard user acceptance reported in project discussion, not a claim of full inherited native acceptance. Research baseline `e25fe42a4a73559064f70c3f5cc82338b4b2ecbc` (master / C04 merge). Branch `feature/domain-based-routing`. [C06 detailed plan](C06_DOMAIN_BASED_COMPOSITE_ROUTING.md), [active plan](IMPLEMENTATION_PLAN.md), [matrix](../../tests/ACCEPTANCE_MATRIX.md). Scope C06.0–C06.8; all C06-E01–56 and N06-01–08 UNVERIFIED. Planning only; no runtime changes, no native experiments or tests executed by planner. Exact planning revision is the branch commit containing these docs; executor records exact implementation baseline at checkpoint.

C05 separate: [status at 8b3f15623151](https://github.com/apathoid/vpn-route/blob/8b3f15623151f1a86763a1b60bdb5043e3237712/docs/roadmap/STATUS.md) reports C05.0 PARTIAL, native subnet allocation/shared table lifetime blockers, no parallel admission. C06 research based on master, not unmerged C05. Confirm production baseline and integration order at checkpoint; do not imply parallel safety.

## Engineering evidence and outstanding obligations

Previous exact baseline evidence: [immutable C04 STATUS](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md), [C05 implementation record](https://github.com/apathoid/vpn-route/blob/8b3f15623151f1a86763a1b60bdb5043e3237712/docs/roadmap/C05_IMPLEMENTATION_RECORD.md) reports 357/357 baseline tests and three successful push workflows on research baseline; not fresh candidate evidence. Preserve all prior test IDs and R01–R59/remediation evidence, [history](HISTORY.md). Inherited native VPN/route/DNS/DoH, REALITY, actual privilege, IPv6/egress, TTY/GUI, lifecycle/cleanup, AWG timing, global VPN coexistence and independent privileged audit obligations remain UNVERIFIED/PARTIAL. No transfer of historical PASS to new SHA.

Source-supported C06 concerns: compiler/root nonempty route assumptions, dnsmasq debug foreground/privileges, internal DNS listeners and loopback/DNAT, native nftset success ordering and error propagation, PBR source address selection, alias/hint scope, authoritative dynamic state and protected destinations. Exact native behavior not established. No chosen production mechanism yet.

## Next action

C06.0A–D source investigation, baseline verification and authorized native experiments where available. Submit decision record and independent architecture checkpoint before implementing C06.1–C06.8. If no approved native environment or viable minimal solution, record blocker and required experiment; do not guess. No merge or privilege expansion authorized.
