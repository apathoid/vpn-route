# Coding-agent reasoning contract

Engineering guidance, not a runtime workflow.

1. Verifiability: tie material conclusions to specific code, observations, contracts or checks.
2. Calibration: OBSERVED — reproduced; SUPPORTED — follows from code/contract; HYPOTHESIS — plausible; UNVERIFIED — required verification not performed. Never invent confidence, results or native guarantees.
3. Causality: distinguish host routing, namespace routes, endpoint reachability, tunnel handshake, DNS/NSS, firewall, TTY, privilege drop and lifecycle. Test alternatives that would change the decision.
4. Ownership: identify source of truth, writer, lifecycle, cleanup and partial-failure effects for each resource.
5. Simplicity: minimize duplication of native work and independent sources of truth; do not generalize from incidental similarities or expand privileges for convenience.
6. Semantics: behavior must be correct for arbitrary valid profiles/settings, not just the current example.
7. Critical review: inspect actual code and failure paths, not promises in a plan. Do not hide concrete defects or turn taste into blockers.
8. Scope: investigation can be broader than implementation; change only the authorized scope. Do not replace external backend responsibilities.
9. Continuity: bring the agreed work to a verifiable result and identify outstanding obligations.

Compact reasoning cycle: task → observed behavior → owner/native contract → risks → minimal solution → verification and attempted falsification. See [engineering instructions](engineering/README.md).
