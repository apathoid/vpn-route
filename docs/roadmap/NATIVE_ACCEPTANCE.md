# Native acceptance

This is a procedure guide for the existing [product acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md), not new criteria. Current evidence and exact revision are in [STATUS](STATUS.md); detailed prior failures, observations and R01–R59 coverage remain in [history](HISTORY.md).

## Environment and evidence

Real privileged tests require separate authorization for a disposable VM or test host, test credentials, controlled endpoints/firewall and a documented safe rollback. Do not run on an ordinary CI runner or an unapproved user's machine. Record the exact revision, nixpkgs/backend versions (vopono, WG/AWG, sing-box), module configuration without secrets, command/exit, expected/observed results, independent network observations and before/after resource inventory. Never publish private configurations, subscription URLs or raw logs.

## Procedures by existing criterion

| Matrix | Procedure |
|---|---|
| A09, A30 | Actual standalone WG, AWG and each supported proxy protocol, including private test REALITY subscription. Verify isolated run and shared attach, genuine handshake/HTTPS/DNS, expected egress and ordinary UID/capabilities/TTY. Test add/update/remove and changed-digest refusal with two attachments. |
| A10, A26 | Test actual composite WG/AWG/proxy pairings in both default/split roles, including two proxies. Use distinct test endpoints, actual route and egress for both CIDR sets, DNS suffix selection, valid DoH and failed TLS without plaintext fallback. Verify managed snapshot/reference behavior. |
| A11, A27 | Controlled loss of each backend, helper termination, daemon/firewall reload and IPv6/DNS/host-direct and wrong-tunnel egress attempts; use independent observer and compare scoped host rules/routes before/after. Verify guard installed before entry, no fallback, and report unconfirmed egress closure on failure. Do not weaken policy to pass. |
| A12, A25 | Real controlling terminal, resizing, shell job control/signals, GUI process actually using target namespace; shared reuse/EOF/idle/accepted stop vs actual teardown, isolated cleanup, restart and subscription update/remove during running sessions. Confirm no forced migration or application status replacement. |
| A13, A14, A27 | Inspect actual deployed module/helper store-path match, explicit user authority, scoped sudo and privilege drop; independent adversarial review/negative tests for malformed/mutated files, symlinks, TOCTOU, config extension parsing, path ownership, environment and unauthorized effects. Include inherited WG/AWG paths. |

Useful diagnostic commands and interpretations are in [diagnostics](../DIAGNOSTICS.md). Distinguish interface/ready marker from remote handshake, host ICMP from transport/HTTPS, and single-URL success from correct composite routing. Do not report packet-level safety from mocked rules or offline schema.

## Remaining obligations and limits

A09–A12/A14/A30 native acceptance remains UNVERIFIED; A13 and A27 remain PARTIAL (source/module/fixtures do not replace native authority and adversarial audit). A25–A26 rootless scenarios are verified at prior checkpoints but native lifetime, roles and route/DNS tests remain open. No real provider import/REALITY handshake or native security audit is established by CI. Verify actual TLS/WS plugin traffic and mux interoperability separately where applicable. Hard SIGKILL, simultaneous cleanup failures, stale vopono resources, root-only residue and non-atomic admission are known boundaries; the existing guard is not an observed packet-level proof. Investigate actual native AWG teardown timings and specific cleanup cause separately from rootless job-table microbenchmarks. Active global VPN/NetworkManager coexistence is not accepted. Historical coverage and measurements are indexed in [HISTORY](HISTORY.md). No additional native execution is authorized by C03.

## C05 parallel check procedures (planned, UNVERIFIED)

See [C05 plan](C05_PARALLEL_VPN_CHECKS.md) and C05-E45–E48 in the product matrix. Only in the separately approved environment above: compare identical test profiles at jobs=1, then 2/4/8/16/32 as safe; repeat and measure actual per-profile outcomes, remote peer interference and throughput. Include WG/AWG, each supported proxy protocol, composite split/default/DNS and host ICMP; verify concurrent startup/teardown and coexistence with active ordinary run and other invocations. Observe actual intended tunnel egress independently, no direct/wrong-tunnel fallback after failure, DNS/IPv6 policy, host route, resource ownership and scoped GC, collision and controlled cancel. Compare before/after namespace/veth/TUN, tagged nftables rules, processes, registry and owned files; report any unknown cleanup. Use controlled test identities and endpoints, no real credentials in evidence. Do not increase jobs on unsafe results. Keep default 1 until native evidence and separate user approval. Planning is not native-test authorization.
