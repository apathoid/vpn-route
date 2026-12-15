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

## C06 native procedures (planned; no execution authorized here)

Use the existing environment/evidence rules above. Use synthetic DNS and endpoints for repeatable tests, independent observers on split/default/host paths, exact native versions, and safe rollback. Record expected/observed, packet path/source IP, actual privileges, failure injection, cleanup and evidence status. Do not equate HTTP success with correct routing.

| Procedure | Scenario |
|---|---|
| N06-01 | User-reported resource scenario: remove only redundant literal IP from private test profile, add matching suffix, fresh isolated check; record actual DNS result, HTTP status and packet path. Keep real profiles private. |
| N06-02 | Synthetic matching A/multi-A/CNAME, immediate TCP/UDP after DNS response, actual current IP/source/interface; PBR-aware inspection if selected. Inject delayed/failed policy update, missing route and protected conflict; no wrong path. |
| N06-03 | Unclassified/default IP, static CIDR and shared IP transition with preexisting default flow; verify no wrong-tunnel traffic, IPv6/direct and proxy DNAT exceptions. |
| N06-04 | Fresh browser instance with verified namespace DNS and no process delegation; matching and unmatched resources, approved alias/SVCB cases, simultaneous tabs and long-lived flows. Test private listeners over UDP/TCP, actual identity/caps. |
| N06-05 | Controlled changing DNS answers, TTL zero/expiry, cache hits, capacity, concurrent duplicate updates, partial failures; sticky classification retained and no false acknowledgement. |
| N06-06 | Multiple shared attachments, idle/teardown, independent isolated namespaces and faulted startup/update/cleanup; compare host resources. Parallel tests only after C05 native ownership contract approved. |
| N06-07 | Controlled split/default loss, dynamic route removal, DNS/classifier failure, cancellation and hung update; verify actual traffic stops rather than falls back; verify egress closure before cleanup. Cover each WG/AWG/proxy in both roles; untested combinations UNVERIFIED. |
| N06-08 | DNS routing independence: matching name resolved via declared default DoH while traffic uses split; corporate DNS via selected role; conflicts and upstream failure fail closed. Verify resolver/relay isolation and no host fallback. |

Critical packet-path, source-address, publication/guard failure and privilege tests must pass before C06 acceptance; unavailable environments are blockers, not grounds for claiming PASS. Inherited native obligations unchanged.

## C06 lightweight routing (current plan)

N06 strict-publication trials are historical. The current [active plan](C06_LIGHTWEIGHT_ROUTING.md) requires actual N-VPN and Host paths and public-domain Dynamic Direct. All N06L scenarios below are UNVERIFIED. No privileged execution authorized by this document.

Use a separately agreed disposable test VM with synthetic credentials/endpoints and independent receiving-side observations; record exact kernel, vopono, iproute2, nftables, dnsmasq, WG, AWG and sing-box versions/build capabilities, interface identities, routes/rules, namespace/host chains, NAT, UID/GID/caps, expected and actual path/source, negative-path observations, fault injection, exit and cleanup. Read-only version inventory before approval is permitted; never run destructive fault tests on an unapproved host. Sequential namespace creation only. Snapshot/rollback and scoped ownership required; no raw private logs in Git. For each critical path prove correct receiver and absence at wrong receivers; ip route get or HTTP alone insufficient. L0 checkpoint A covers WG/AWG/proxy, multiple proxy, Static/Dynamic Direct, host INPUT/FORWARD, route failure, conntrack and DNS privileges; remaining L2–L8 scenarios build on those results. The approved disposable NixOS VM is available and runs in CI. L0 probes and their observed results are recorded in the architecture checkpoint; N06L rows remain full product acceptance obligations, not automatically promoted by feasibility probes. User accepted scoped host delegation on 2026-12-15. Checkpoint A native feasibility PASS on 165be7f38c9ab9dfa24b851b1214a12e84ab715d, Native VM 49629953430. No N06L product row is promoted by this probe; full native product tests remain required.

| ID | Scenario | Status |
|---|---|---|
| N06L-01 | Legacy composite with two VPNs | UNVERIFIED |
| N06L-02 | WG + Static Direct | UNVERIFIED |
| N06L-03 | AWG + Static Direct | UNVERIFIED |
| N06L-04 | sing-box + Static Direct | UNVERIFIED |
| N06L-05 | Three WG tunnels with distinct static routes | UNVERIFIED |
| N06L-06 | WG default to dynamic WG | UNVERIFIED |
| N06L-07 | WG to AWG and reverse | UNVERIFIED |
| N06L-08 | WG/AWG to sing-box | UNVERIFIED |
| N06L-09 | sing-box to WG/AWG | UNVERIFIED |
| N06L-10 | sing-box A to sing-box B | UNVERIFIED |
| N06L-11 | Three sing-box instances | UNVERIFIED |
| N06L-12 | Multiple VPNs + Host in one namespace | UNVERIFIED |
| N06L-13 | Dynamic Direct for public domain | UNVERIFIED |
| N06L-14 | Actual TCP/UDP source and return path | UNVERIFIED |
| N06L-15 | Protected VPN endpoint matches learned address | UNVERIFIED |
| N06L-16 | Pinned DNS/DoH address matches learned address | UNVERIFIED |
| N06L-17 | Learned address outside AllowedIPs | UNVERIFIED |
| N06L-18 | Shared IP across VPN directions | UNVERIFIED |
| N06L-19 | Shared IP across VPN and Dynamic Direct | UNVERIFIED |
| N06L-20 | Static Direct conflicts with Dynamic VPN | UNVERIFIED |
| N06L-21 | nftset capacity exhaustion | UNVERIFIED |
| N06L-22 | Missing nftset entries with cached DNS | UNVERIFIED |
| N06L-23 | TCP DNS followed by immediate application connection | UNVERIFIED |
| N06L-24 | Multi-A, CNAME, changing DNS records | UNVERIFIED |
| N06L-25 | Classification change during active TCP | UNVERIFIED |
| N06L-26 | Classification change during active UDP | UNVERIFIED |
| N06L-27 | Selected PBR route deletion | UNVERIFIED |
| N06L-28 | Individual VPN failure | UNVERIFIED |
| N06L-29 | dnsmasq/DoH relay failure | UNVERIFIED |
| N06L-30 | Partial startup and subsequent restart | UNVERIFIED |
| N06L-31 | Host firewall/NAT and existing global VPN | UNVERIFIED |
| N06L-32 | Host INPUT, DNAT and changed local destination | UNVERIFIED |
| N06L-33 | Application source/interface binding | UNVERIFIED |
| N06L-34 | Wrong egress attempt | UNVERIFIED |
| N06L-35 | IPv6, local destinations and proxy DNAT | UNVERIFIED |
| N06L-36 | Shared session with several applications | UNVERIFIED |
| N06L-37 | Two independently created sequential sessions | UNVERIFIED |
| N06L-38 | Browser use case with multiple directions | UNVERIFIED |
| N06L-39 | Large static and domain policy | UNVERIFIED |
| N06L-40 | Cleanup of all owned session resources | UNVERIFIED |
