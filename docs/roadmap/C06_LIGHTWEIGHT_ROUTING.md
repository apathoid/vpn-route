# C06 — Native multi-VPN and domain-based routing

## Direction and boundaries

User-authorized 2026-12-13 plan supersedes the earlier two-direction/snapshot proposal ([historical revision](https://github.com/apathoid/vpn-route/blob/1b552f665299833e2b9181e407e28cfcb2a85901/docs/roadmap/C06_LIGHTWEIGHT_ROUTING.md)). Implementation baseline/master: e25fe42a4a73559064f70c3f5cc82338b4b2ecbc. Starting planning HEAD: 1b552f665299833e2b9181e407e28cfcb2a85901. Scope L0–L8, C06L-E01–E65 and N06L-01–40. C05 remains separate. See [checkpoint](C06_ARCHITECTURE_CHECKPOINT.md), [status](STATUS.md), [matrix](../../tests/ACCEPTANCE_MATRIX.md) and [native procedures](NATIVE_ACCEPTANCE.md).

One composite namespace with N real WG/AWG/sing-box connections (including same-kind and mixed backends), a VPN default, static IPv4/CIDR and dynamic domain suffix routes to any VPN or explicitly to Host. No architectural two/three-tunnel ceiling; document actual resource/native limits. Host default and automatic failover are out of scope. Dynamic Direct for public domains without manual eligible CIDRs is mandatory; an exact-name startup snapshot is not a substitute. Retain all valid legacy profiles, independent VPN-pinned DNS/DoH, existing CLI/TTY, shared/isolated and native lifecycle.

Native dnsmasq nftset discovery, Linux RPDB/FIB, nftables and scoped SNAT when justified, conntrack; existing vopono WAN/NAT. No own DNS frontend/parser/cache/ACK, FakeIP, dnsdist, transparent application proxy, routing daemon, persistent IP/connection registry, cross-namespace dynamic set replication, upstream patch, new sudo grant, universal backend/firewall framework, new permanent service or IPv6 expansion. No global host policy changes. Do not select workarounds by weakening guards. No unapproved privileged experiments.

## Product and data contract

Illustrative generalized routing (not executable until native acceptance and manifest integration):

```json
{
  "version": 1,
  "connections": {"personal": "personal-profile", "work": "work-profile", "extra": "extra-profile"},
  "routing": {
    "default": "personal",
    "rules": [
      {"via": "work", "domains": ["company.example"], "destinations": ["10.20.0.0/16"]},
      {"via": "extra", "domains": ["media.example"]},
      {"via": "@host", "domains": ["public.example"], "destinations": ["192.168.1.0/24"]}
    ]
  },
  "dns": {"default_servers": ["198.51.100.53"], "rules": []}
}
```

Names/addresses are illustrative. The proposed additive Host token is @host, outside the legacy connection identifier grammar; a valid existing connection named direct remains a VPN. Host is not a profile/backend. The pure contract can normalize this shape; existing executable compiler/manifest remain legacy until their independently validated migration. Final public syntax and documentation must match actual implementation. DNS upstream role is independent of the application's direction; no implicit host resolver. Do not change application DNS/IPC/browser behavior by force.

Known static/learned IP policy and unavailable selected route are fail-closed. Discovery is best effort, not a strict domain boundary. A DNS response need not wait for successful nftset registration. Unknown/missed IP uses ordinary effective IP policy (including other learned sets, then VPN default), not automatic fallback. Domains sharing an IP share one effective direction. DoH, cached addresses, missing aliases/CNAME/HTTPS/SVCB hints, capacity and external process delegation can miss classification. A learned Direct IP is explicit permission to reach that IP over Host, not proof of domain identity; if a competing VPN classification is missing, a shared IP can use Direct. No claim that precedence fixes incomplete discovery. DNS-derived addresses may persist until session ends; no automatic TTL equivalence or migration. Document stale-address risk and browser resolver requirement.

## Effective routing policy

One normalized source for routing classifier, route tables and final guard. Fixed precedence: protected path (endpoint, DNS pin, service/local traffic with appropriate protocol/port restrictions); static VPN; static Direct except conflict with known dynamic VPN => DROP; dynamic VPN by first appearance of the direction in ordered user rules; dynamic Direct; default VPN. No protected destination override. Overlapping static ranges across directions rejected; static VPN overrides dynamic VPN or Direct; known dynamic VPN overrides dynamic Direct. Multiple dynamic VPN sets resolve by explicit direction priority, not JSON key sort. Selected unavailable or unsupported destination => DROP/prohibit, never fallback. Default-interface loss can prevent initial local FIB lookup before route-output classification (hypothesis after observed Direct availability failure); resolve in L0 without ordinary WAN fallback. No silent change to availability contract. Same-direction suffixes collapse; identical or nested suffixes across directions rejected; shared IP conflict handled by IP priority. Private LAN and corporate networks are valid when authorized, not globally excluded. Guard actual egress, source and current effective policy; no unconditional established acceptance.

## Ownership

CLI captures profiles and compiles; pure composite_policy normalizes direction/static/suffix policy and coverage; composite_dns_contract owns DNS data validation; composite_privileged independently validates immutable packaged contracts, captured bytes and native resources and owns setup/admission/teardown. Existing adapters own backend details only. If justified, extract deterministic native policy generation into one module; no independent state owner. dnsmasq owns DNS/cache and namespace-local sets; kernel owns routes, packet classification, NAT and connection tracking; vopono owns namespace/veth/native host infrastructure. Root accepts data, not caller commands/marks/table IDs/paths/interface identities. Validate all actual endpoints, AllowedIPs, address networks, backend capabilities and resources; no arbitrary privilege expansion.

<a id="l0--one-compact-native-feasibility-experiment-then-choose"></a>

## L0 — native feasibility and checkpoint A

Historical synthetic observations supplied by user: nftset and mark PBR PASS; OUTPUT-only final interface check FAIL, POSTROUTING PASS; source without SNAT FAIL in tested topology, scoped SNAT and TCP/UDP PASS; no route fallback PASS; nftset overflow and restoration from cache do not guarantee classification. These are supplied experiment results, not native production proof. Native WG/AWG/sing-box pairwise and three-proxy probes, Static Direct and integrated WG/Direct synthetic feasibility now PASS; negative single-guard WAN-default experiment UNSAFE. The separate FIB/final guard candidate passed individual failures, persistent WG↔Direct and independent host INPUT/DNAT tests. See current checkpoint for exact evidence and accepted scoped host-trust decision and remaining technical fault gate; these are not production acceptance. See checkpoint for evidence boundaries. No new privileged work without separately approved disposable VM, synthetic endpoints/credentials, independent receiving-side capture and safe rollback. Sequential namespace creation only; record exact kernel/backend/tool versions and routes/rules/firewall/NAT before/after.

- WG and AWG separately: multiple real interfaces, selected static/dynamic PBR, actual source/AllowedIPs at both ends, TCP/UDP return, missing route and failed interface without wrong-tunnel/Host packets. Verify AWG userspace lifecycle.
- sing-box system-stack TUN: WG/AWG default to proxy, proxy default to WG/AWG, two and three proxies, hook/DNAT/listener/address/resource collisions, transport pinning, payload capabilities. Do not infer native path from ip route get.
- Static Direct through actual vopono WAN/veth/gateway/forwarding/NAT: verify source/return, host INPUT vs FORWARD, unlisted WAN traffic, host firewall/global VPN, route loss, interface ownership and scoped cleanup. Investigate native open-hosts only if its actual contract fits.
- Dynamic Direct: separately prove namespace destination authorization and host transit. Prefer existing native vopono permissions. Candidate is session-scoped host transit delegating destination authorization to root-owned namespace policy with both independent native FIB/terminal routing and final egress/source barriers, sharing one learned set. Reject single-guard WAN-default model (observed unsafe). Do not assume fwmark survives veth. The user explicitly accepted this scoped trust boundary on 2026-12-15 (see DECISIONS.md). Integration remains gated on technical proof; do not broaden the agreed scope. Reject blanket accept, dynamic cross-namespace set sync, forwarding daemon. Static eligible CIDRs alone do not satisfy C06. Fault tests: missing/partial guard, unlisted IP, bad source, host-local services, other namespace, host DNAT, DNS or route loss, interface-name reuse, cleanup failure, no Direct policy. No broad host permission as workaround.
- Active TCP/UDP before/after direction changes including Direct to VPN and reverse: no mismatched source/wrong path; termination allowed. Check final post-SNAT source first; native ct mark only if necessary. No own flow map or migration.
- dnsmasq nftset privileges: exact UID/GID/capabilities, UDP/TCP, foreground options and child behavior; ordinary apps must not gain capabilities.

Checkpoint A matrix: WG/PBR/SNAT; AWG/PBR/SNAT; sing-box/PBR/SNAT; multiple sing-box; Static Direct; Dynamic Direct public domains; host INPUT/FORWARD; route failure; conntrack; DNS privileges. Each PASS/BLOCKED with observed evidence or UNVERIFIED if unavailable. Independent pure L1 work permitted without native environment; never activate unproved network paths. No invented PASS.

## L1 — generalized policy and independent validation

Audit two-role assumptions in compiler, DNS contract, privileged validator/guard, proxy resource indices, CLI/capture/digest/catalog, session timeout, package and tests. Introduce common pure routing normalization, bounded input/compiled counts, domain ASCII/A-label and label-length validation, CIDR union and cross-direction conflicts, priority preservation. Host token must not reinterpret a legacy name. Generalize DNS upstream selection and all-role AllowedIPs/capability/endpoint validation now. Check all connected subnets including WAN and generated TUNs; no automatic user WG address renumbering. Final data-only manifest (new internal version if needed) independently checks strict structure, canonical policy, captured config identity, indices, endpoints/actual capabilities, protected/connected destinations and limits. Immutable package includes shared modules. Keep legacy manifest valid; unsupported new profiles rejected until native integration. Pure normalization is not complete L1 or native acceptance.

## L2 — native multi-VPN static routing

Generalized loop using existing adapters; unique interface names, captured file identities, AWG sockets, proxy TUN addresses and listeners; register owned resources before failure-prone steps. Preserve endpoint pinning and transport scope. Native main FIB default VPN, explicit routes and DNS/endpoint pins, batch route setup. No PBR/SNAT for static-only unless proven necessary. Guard prevents fallback under route/interface loss and bound sockets; confirm real packet paths for several same-kind/mixed tunnels.

## L3 — Static Host direction and checkpoint B

Reuse verified vopono WAN identity/gateway/native NAT; explicit source/destination-scoped host FORWARD and return, no implicit host INPUT or cross-namespace access. Guard first and scoped cleanup. Direct means host network as configured, not guaranteed bypass of host-global VPN. Do not alter global firewall/default policy or install unrelated interfaces. Checkpoint B: one VPN + Host, legacy two VPN, two VPN + Host, three VPN, three VPN + Host; all native kinds, real TCP/UDP and static failure.

## L4 — native domain classification and policy routing

Namespace-local bounded IPv4 nftset per direction with domains, installed before dnsmasq; native suffix directive (e.g. --nftset=/company.example/4#inet#vpn_route_guard#domain_dst_1). No polling/export/custom DNS cache. Session-local sticky learned IPs, no TTL eviction initially unless a validated native mechanism improves safety; document cache/capacity diagnostics, old address retention, shared reuse and fresh sessions. nftables route hook assigns namespace-local marks from the effective policy; deterministic noncolliding table IDs, rule priorities, terminal prohibit/no fall-through; only needed tables. Reject unsupported dynamic destinations outside WG/AWG AllowedIPs, no rewrite of AllowedIPs or fallback. Re-evaluate effective destination policy at final egress; changed classification causing mismatch => DROP. Validate native hook priorities with proxy DNAT. Do not admit apps to incomplete L4/L5 path.

## L5 — final guard, scoped SNAT and checkpoint C

Initial fail-closed guard; OUTPUT classification/protected/local restrictions; POSTROUTING actual egress guard; narrowly scoped SNAT when reroute source correction needed; final source validation after NAT; terminal guard. Exact hook ordering follows native evidence. Check actual interface and source, not marks alone. Choose correct backend source by validated contract, reject ambiguous addresses if no justified selection. No unconditional namespace masquerade or SNAT for legacy static-only. Native conntrack binding can outlive classification; check new egress and source, no established bypass, optional native ct mark only on demonstrated need. Preserve backend endpoint traffic and DNS pins with narrow exceptions; validate sing-box DNAT/listener handling. Extend admission to require all mandatory chains, not only old OUTPUT marker; atomic nftables load where possible, block partial iproute2/nftables setup. Checkpoint C requires native dynamic VPN TCP/UDP, correct source/interface, route failure, active flows, protected transport and proxy compatibility plus admission.

## L6 — Dynamic Direct and checkpoint D

Implement only L0-proven host transit within the explicitly agreed 2026-12-15 boundary, same direction model/classifier and guard. No mandatory manual public CIDRs, no separate Direct engine or host dynamic registry. Scope host permission to explicit Direct sessions; VPN-only and static-only do not gain broader dynamic permissions. Exercise Direct-only learned IP, VPN/Direct and multi-VPN shared IP, static VPN vs Direct, static Direct vs known VPN (DROP), protected overlaps, missing Direct route and missed classification; reproduce missing VPN classification with retained Direct as limitation. Preserve DNS/DoH, independent suffix policy and payload restrictions. DNS failure retains safe policy or controlled teardown; no clearing sets that expands Direct, watchdog or restart service. Checkpoint D requires public-domain Dynamic Direct; unavailable/unsafe host path leaves C06 PARTIAL/BLOCKED, never optional.

## L7 — lifecycle and CLI

Independent root validation; ownership/native capability checks; initial guard before scoped host permissions; sequential adapters; complete routes/guard/SNAT/sets; existing DNS processes; readiness validation before admission. Preserve safe intermediate states and fault-inject every step (validation, backend, routes/sets/guard/SNAT/DNS, cancellation, readiness). No admission or orphaned processes on failure; no restart over unowned residue. Existing lifecycle detects required processes, safe guard or teardown on failure, no route/flow monitor. Bounded timeout based on actual startup cost, not unlimited; distinguish setup ready from handshake/reachability/native acceptance. Teardown revoke admission, close all egress, revoke host permission, stop owned processes, release interfaces/resources; WAN-down alone does not close VPN paths. Namespace owns its tables/sets/conntrack naturally. CLI run/check/list/status/stop/shared/isolated/verbose unchanged; no C04 dashboard redesign, no new flags, preserve TTY and app status. Useful diagnostics only, no secrets.

## L8 — final acceptance and documentation

Preserve all 357 baseline test IDs and existing workflows, add pure/compiler/root validation, backend combination, priority, native generation, DNS, privilege, lifecycle and failure regressions. Independent actual receiving-side evidence for WG/AWG/sing-box in both roles, several same-kind/mixed VPNs with Host; verify wrong-path absence, not only success. Browser: fresh namespace process and namespace resolver, default personal, corporate work, second personal, public Direct/LAN, parallel tabs, multi-A/aliases, changed DNS/cache/shared IP and long-lived TCP/UDP/QUIC where supported; no manual IP updates. Measure legacy startup, N startup, DNS latency, batch routes, bounded sets, packet processing, host rules and teardown without benchmark framework. Review single policy ownership, modular cohesion, native differences, error/cleanup, privilege, no unnecessary layers. Run bash scripts/check.sh, Nix/distribution and all three CI workflows on exact final SHA. Final docs ARCHITECTURE/CONFIGURATION/SECURITY/PRODUCT/DIAGNOSTICS/README/CHANGELOG must describe actual implemented contract; historical two-role D07 superseded only for accepted new scope. Preserve inherited native acceptance.

All criteria must be evidenced before final C06 PASS, in particular E30 and E61–E65. Report branch/baseline/HEAD, implemented/unimplemented scope, architecture and native choices, final schema, host trust boundary, files, compatibility, exact tests/CI, native packet evidence, performance, risks and deviations. No PR or merge before independent review.
