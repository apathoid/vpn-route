# C05-R2 — Native Lifecycle Feasibility (final research checkpoint)

**Verdict:** native unsafe concurrent allocation REPRODUCED; no minimal safe coordination contract demonstrated. **C05 parallel VPN admission remains BLOCKED.** The current production sequential guardian remains unchanged. This is a feasibility decision, not a claim that parallel VPN is impossible in every backend/version.

## Environment and exact evidence

- Repository: `apathoid/vpn-route`, `feature/parallel-checks`, native tested SHA [`21846761d0596e9eb23b95331ff400b838ac93d6`](https://github.com/apathoid/vpn-route/commit/21846761d0596e9eb23b95331ff400b838ac93d6).
- CI: [Native VM run 49801908416](https://github.com/apathoid/vpn-route/actions/runs/49801908416), job 153435988468, **FAIL**, because guardian-owner-loss retained resources. Three *separate disposable* NixOS guests completed their scenarios: guardian exit 1, explicit exit 0, concurrent create-only race exit 0. Phase exit 0 means the investigative probe completed, **not** Native Safety Gate PASS.
- Exact-SHA standard CI: Static 49801908513 SUCCESS, Regression 49801908429 SUCCESS, Distribution 49801908425 SUCCESS. Regression 380/380 PASS, all 372 C05-R1 baseline test IDs retained.
- Guest: Linux 6.18.60, installed vopono **1.0.1** daemon/client, WireGuard tools 1.0.20260223, AWG tools 3.1.20260812, sing-box 1.14.4, iproute2 7.2.0, nftables 1.1.7. Synthetic-only WG identities, controlled receiver, dedicated host/peer veth. No user-host privilege testing, credentials or application traffic during the concurrent create-only experiment.

## Observations

### R2-NATIVE-01: simultaneous native setup allocates the same subnet

A fresh guest launched **two** `vopono exec --create-netns-only true` commands under the test UID with distinct native names and independent WG profile keys. Test-run monotonic observations (seconds, guest-local):

| t | Observation |
|---|---|
| 1.1097 | Two wrappers launched (PIDs 816, 817) |
| 1.1542 | Two concurrent native client processes observed (819, 821) |
| 1.2205 | Both distinct names present: `vo_vr0c0511-u1000`, `vo_vr0c0512-u1000` |
| 1.4322 | Two host-side veth devices simultaneously held **10.200.1.1/24** |
| 1.9879 / 2.0744 | Both native create-only commands reported exit **0**, distinct created namespaces |
| 2.1821 | `concurrent-native-subnets` event: `unique=false` |

Host-side inventory (no `ip netns exec` into subject namespaces during transition):
- `v355b85f268d5_d` → `10.200.1.1/24`
- `vda51b020e8a4_d` → `10.200.1.1/24`

**OBSERVED:** concurrent successful native namespace creation with conflicting host-interface IP/subnet allocation. This directly validates the previously source-supported `get_target_subnet` read/allocate race. No application was admitted and no packet misrouting or leak was tested in this phase; do not infer one. One reproduced unsafe interleaving is sufficient to reject the assumption that the allocator is concurrency-safe; it does not quantify collision frequency.

### R2-NATIVE-02: native explicit stop is usable but not a concurrency transaction

The corrected syntax, `vopono stop namespace NAME --json`, was tested in two contexts.

1. In the independent explicit guest, native create-only, attach and keep-alive succeeded; B2-WG helper guard installation allowed the expected receiver request, and guard revocation denied a later entry. SIGKILL of the verified **native client** exited with 137 while the harmless test `sleep` survived in the persistent namespace. A subsequent **authorized native stop** terminated that test application and removed the namespace; `B1-stop-active` OBSERVED with app alive before stop / not alive afterward; explicit phase status **0**.
2. In the concurrent guest, after both conflicting namespaces were created, sequential stops returned JSON `namespace_removed: true`, with each target name removed. The other name/inode persisted after first stop. The host NAT table still had two rules after the first native stop (one namespace remained); native NAT/bridge tables disappeared after stopping the final namespace. This shows a limited **sequential recovery** in that specific artificial guest, not isolation of overlapping live applications or a safe cross-invocation cleanup barrier.

The control command is inherently destructive to applications attached to the target namespace. Ownership of a namespace by UID is not exclusive ownership by a vpn-route invocation. No autonomous, restart-safe owner-loss recovery was demonstrated. A successful name-removal response cannot be generalized to atomic completion of all overlapping allocations/teardowns.

### R2-NATIVE-03: guardian owner loss leaves native resources

In the guardian guest, normal single and multi-target WG HTTP checks, optional startup probe, direct-WAN negative check, active A while checking B, shared reuse/idle and explicit shared stop passed their defined limited checks.

After a **verified SIGKILL of the vpn-route owner**, the pre-fault HTTP request had reached the controlled WG receiver. The helper readiness marker disappeared; two following VPN/WAN-bound HTTP attempts both exited **28**, neither appeared in receiver logs. However the same named namespace was still present about 22 seconds after the kill, including WG/veth/routes and terminal DROP; no namespace PIDs at failure inventory. This repeat used **non-entering host-side observation** during normal transitions, avoiding an earlier observer-confounding issue. It is an observed incomplete teardown in the existing guardian lifetime, not a claim of leaked packets or a proof that every host failure is fail-closed.

Earlier repeated run [49600349304](https://github.com/apathoid/vpn-route/actions/runs/49600349304) recorded the same category of owner-loss residue. Ordinary multi-target no longer retained namespace once intrusive observation was eliminated. Separate ordinary tests also showed B native setup beginning before A's native namespace disappeared after A client exit: *client command exit is not native completion*.

## Backend source comparison and available alternatives

Checked installed vopono 1.0.1 against upstream source [tag SHA 1d4d774](https://github.com/jamesmcm/vopono/tree/1d4d774f7e11e8132fbc080289f3964faa27276b). The daemon dispatches admitted clients in threads, limiting admission to 8 per UID and 32 total rather than serializing native setup. `get_target_subnet` enumerates assigned host addresses and returns the first free `10.200.x.0/24`; there is no atomic reservation before veth assignment. `HostMasquerade::drop` checks namespace lock state and may delete entire shared tables at last-owner teardown, without a common startup/teardown transaction.

[Latest published upstream release 1.0.2](https://github.com/jamesmcm/vopono/releases/tag/1.0.2) (2026-09-20) improves baseline behaviors, including first-use configuration directory creation. [PR #390](https://github.com/jamesmcm/vopono/pull/390), merged 2026-10-28 into upstream master (where Cargo.toml declares 1.0.3), improves stale client locks, persistent cleanup and competing teardown. **PR #390 is later than the latest published release**, and its diff does **not** provide atomic subnet allocation or a common shared NAT/bridge startup/teardown barrier. No upstream or local patch or package upgrade was performed; master is SOURCE-REVIEWED, not native-tested here.

| Approach | Native evidence and decision |
|---|---|
| **A. Existing guardian + narrow application-level lock** | Already-successful user/command exit precedes native namespace removal; owner SIGKILL may leave resources. A process-owned lock is released on crash while native cleanup has no confirmed completion boundary. **Not sufficient.** |
| **B. Explicit native create-only/stop** | Valid WG guard/stop integration and deterministic *tested* explicit stop, but persistent state survives client loss, stop kills attached apps, and concurrent create-only itself assigned duplicate subnet. **Not sufficient.** |
| **C. Guardian + explicit stop** | Combines behaviors but cannot atomically reserve native subnets or safely select ownership of a foreign/same-UID application after a crash. Requires a native contract or a forbidden second control plane. **Not sufficient.** |
| **D. Existing/new upstream capabilities** | 1.0.2 / master #390 do not fix core allocator/shared-table races. No backend-provided globally respected narrow serialization or resource completion token identified. **Not sufficient in checked versions.** |

## Architecture decision and stop condition

**Decision C05-R2: Native Safety Gate BLOCKED.** The duplicate-subnet collision is empirical, not merely a hypothetical race. Under the agreed constraints, do **not** implement production C05 parallel VPN admission or a speculative cross-invocation lifecycle lock. Retain the existing sequential guardian and independent multi-target CLI/GC/completion improvements. Do not silently interpret explicitly requested parallelism as safe sequential fallback.

To reconsider, require actual evidence for a backend-level **atomic allocation or equivalent globally honored startup protocol**, safe lifetime of shared NAT/bridge rules, invocation-safe ownership and cleanup, a trustworthy teardown completion barrier, and crash/abort behavior that cannot damage an unrelated running application. A future stable upstream release implementing those properties may be tested in a dedicated compatibility iteration. The project must not replace the backend with a native registry/recovery engine/daemon, expand sudo authority, or patch upstream locally merely to satisfy the milestone.

No parallel executor, performance speedup, DNS/IPv6/AWG/proxy/composite native concurrency, other-UID conflict, live ordinary-run protection under *concurrent* native mutations, or comprehensive packet-level failure security is claimed. These remain UNVERIFIED, not PASS; C05.1–8 / E45–E75 native acceptance cannot be closed. The C05-R2 *research* is complete with a confirmed blocker. No PR or merge authorized.

## Executable guard correction (after reproduced collision)

The first R2 evidence run recorded `concurrent-native-subnets.unique=false` but the investigative `race` phase exited 0 after successfully collecting evidence and stopping both owned namespaces. This distinction was documented above. A subsequent test-only correction makes a missing or duplicate host subnet a **FAIL** after native stop, so a future Native VM run cannot accidentally report success when the same known violation recurs. A conflict-free one-shot run remains merely OBSERVED, not proof of safe general concurrency. The recorded collision and resulting architectural stop decision do not depend on the correction.

## Final exact-SHA replay of the native safety criterion

[Native VM 49803949807](https://github.com/apathoid/vpn-route/actions/runs/49803949807), job 153443195175, on executable test SHA [`1613003332057cefc6359986a7fa8f121b01ccdc`](https://github.com/apathoid/vpn-route/commit/1613003332057cefc6359986a7fa8f121b01ccdc): **FAIL for two independent, observed safety reasons**, not a harness crash. All three guests completed and disposable VMs exited; results: guardian **1** (owner SIGKILL: terminal revocation, subsequent controlled HTTP failures, retained network namespace/resources); explicit **0** (B2 WG guard/revocation and B1 native client loss + native stop, child terminated/name removed); race **1** (both native create-only calls return 0 and create distinct namespaces, but two host veth interfaces hold **10.200.1.1/24**; the corrected `R2-concurrent-native` scenario reports FAIL after owned native stops). The unexpected-subnet regression guard works, independent of guardian failure. No application packet was launched in the race guest.

Exact test SHA standard workflows: [Static 49803949713](https://github.com/apathoid/vpn-route/actions/runs/49803949713), [Regression 49803950897](https://github.com/apathoid/vpn-route/actions/runs/49803950897), [Distribution 49803949903](https://github.com/apathoid/vpn-route/actions/runs/49803949903), all **SUCCESS**; regression job 153443015977 reports **380/380** in 46.177 seconds, all 372 R1 baseline IDs retained. This is the final executable research checkpoint. The documentation-only recording commit after this replay does not alter test/runtime behavior. Native CI red is **correct**: clearing it without a validated backend contract would conceal an experimentally demonstrated violation.
