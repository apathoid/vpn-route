# STATUS — C05-R1 research checkpoint (Native Safety Gate blocked)

## Current product state

C01–C04 merged. C04/C05 baseline [e25fe42a4a73559064f70c3f5cc82338b4b2ecbc](https://github.com/apathoid/vpn-route/commit/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc), [PR #3](https://github.com/apathoid/vpn-route/pull/3). C04 dashboard user acceptance is not inherited native/security acceptance. Prior detailed evidence and limitations: [immutable C04 STATUS](https://github.com/apathoid/vpn-route/blob/e25fe42a4a73559064f70c3f5cc82338b4b2ecbc/docs/roadmap/STATUS.md), [HISTORY](HISTORY.md).

Active branch `feature/parallel-checks`: C05.0–8, C05-A/B/C and C05-R1.0–8; C05-E01–E75, C05R1-E01–E30 in [matrix](../../tests/ACCEPTANCE_MATRIX.md). See [active plan](IMPLEMENTATION_PLAN.md), [detailed plan](C05_PARALLEL_VPN_CHECKS.md), [implementation record](C05_IMPLEMENTATION_RECORD.md).

GC captured-handle correction and seven regressions preserved; explicit multiple selection, persistence, cancellation and completion fixtures implemented. Runtime, guardian, privilege grants, vopono and default sequential execution unchanged. No parallel executor or new control plane. Native Safety Gate BLOCKED.

## Exact-revision evidence

| Revision | Standard CI | Native experiment |
|---|---|---|
| a96d977d6dd5f140c109cc5d807395fa9d94b162 | 3/3 SUCCESS, 372/372 | Not run |
| eebbc10cebb34ca9a1fc8b2eb552e24beb124006 | 3/3 SUCCESS, 379/379 | [49594631446](https://github.com/apathoid/vpn-route/actions/runs/49594631446): guest boot/daemon/CLI, native lock EACCES |
| 550f08025e15a26904446a8e03193f645035ba08 | static/regression SUCCESS, 379/379 | [49598007794](https://github.com/apathoid/vpn-route/actions/runs/49598007794): config ownership fixed, ready, HTTP timeout; name still observed after wrapper exit then absent |
| 2f0da86c1b13fdef9efedd749530367fd58f7c8b | 3/3 SUCCESS, [379/379](https://github.com/apathoid/vpn-route/actions/runs/49598981789), 372 baseline IDs retained | [49598981881](https://github.com/apathoid/vpn-route/actions/runs/49598981881): N05-01/02 and sequential multi-target positive receiver; retained A namespace; intrusive observer confound |

| fb4ecaf1eb8c0d0e0ce6c2dbb1603d43e84d39a4 | 3/3 SUCCESS, [379/379](https://github.com/apathoid/vpn-route/actions/runs/49600349236) | [49600349304](https://github.com/apathoid/vpn-route/actions/runs/49600349304): ordinary guardian scopes PASS; owner-loss residue FAIL; explicit B2-WG PASS, B1 active-stop fixture blocked |
| c2e3d68f9399a3199069623274ecf5b0e1d22d00 | 3/3 SUCCESS, [380/380](https://github.com/apathoid/vpn-route/actions/runs/49601123065), 372 baseline IDs retained | Rootless PTY-only change; previous native SHA unchanged in runtime/harness |

Historical exact CI/test counts and source refs in implementation record. Subsequent revision 87914d37295a1a7784fe8a2f13983c133bfae940 has 3/3 standard CI SUCCESS; Native 49602438274 CANCELLED after guest results (see implementation record). New R2 candidate requires exact-HEAD CI. Test guest kernel 6.18.60, vopono 1.0.1, WG tools 1.0.20260223, AWG tools 3.1.20260812, sing-box 1.14.4, iproute2 7.2.0, nftables 1.1.7. Actual installed user's host versions not checked.

## Native research and decision

Source-supported: eight connections/UID and 32 total; non-atomic subnet selection and shared NAT/bridge lifetime; same-UID reuse not exclusive reservation. Actual non-entering VM repeat verifies ordinary sequential WG paths, optional probe, healthy direct rejection, active A/B coexistence, shared reattach/idle/stop. Earlier ordinary residue was confounded by observer entry and did not recur. Actual timeline nevertheless shows B native client and namespace before A namespace disappears after A native client exit. Owner SIGKILL left a namespace with WG/veth/routes, terminal DROP and native NAT/bridge despite empty namespace PIDs and native list at final inventory (~23 s after kill). Post-revocation VPN and WAN-bound HTTP attempts both timed out without receiver nonce; no broader packet guarantee. Independent explicit B1 create/attach/keepalive and B2-WG guard install/revoke succeeded; native-client-loss/active-stop blocked by fixture process identification before fault/stop. Matcher correction prepared, requires VM verification. See exact timestamps and scope in [implementation record](C05_IMPLEMENTATION_RECORD.md).

Decision C: insufficient evidence for minimal safe coordination; concrete blockers established. Retain guardian runtime and default sequential execution; reject client-exit-only lock, name-only completion, and unverified persistent create-only/stop replacement. No persistent registry, recovery engine, resource-aware scheduler, continual production observer, backend patch or privilege expansion. Native Safety Gate BLOCKED; no production coordination or parallel executor until independent review of a minimal safe approach. VM/KVM works in GitHub Actions; user-host execution not required for controlled experiments. Authorization is for disposable guests only.

## Current acceptance and next action

C05R1-E01–E10 verified rootless at c2e3d68f (380/380, actual Bash/Zsh PTY); E11–E16 actual guest/testbench/versions observed. E17/E18/E24 scoped native observations, not full native safety; E19/E20 partial (B1 ordinary operations and B2 WG, active stop/fault and other backends open); E21/E22/E23/E25 documented unknowns/blockers and comparative decision C, not positive concurrency or complete failure acceptance. E26/E27 confirmed by diff, E28 reproducible native CI command, E29 tested-revision CI recorded (new candidate pending), E30 consolidated evidence subject to review. C05-E52 comparative blocker documented; E53/E72 not satisfied. No native concurrency/benchmark PASS.

Do not proceed to production parallel execution. Review this checkpoint independently. If another native experiment is warranted, rerun the corrected explicit identification path in [native-c05](../../nix/tests/README.md) and retain exact evidence. Further experiments conditional on a credible minimal native ownership/reclamation contract; do not attempt forced recovery of residual namespaces. No PR/merge/default increase.

Inherited real NixOS/native connectivity/egress, AWG/sing-box (REALITY included), composite route/DNS/DoH, TTY/GUI, firewall failure/cleanup, actual privileges and independent security audit remain UNVERIFIED/PARTIAL as applicable (A09–A14, A25–A27, A30); global VPN/NetworkManager coexistence and crash/reload remain open. Preserve C01–C04 IDs, R01–R59 and all remediation evidence. Rootless results are not packet proof. See [native acceptance](NATIVE_ACCEPTANCE.md).

## C05-R2 — final native feasibility result

**REPRODUCED UNSAFE CONCURRENT SUBNET ALLOCATION.** Native tested exact SHA `21846761d0596e9eb23b95331ff400b838ac93d6`; [workflow 49801908416](https://github.com/apathoid/vpn-route/actions/runs/49801908416), job 153435988468. Guardian phase 1 due observed owner-loss native namespace residue; explicit phase 0 (real WG B2 guard, verified native-client SIGKILL and successful `vopono stop namespace NAME --json` killing the test app/removing its owned namespace); race phase 0 **only means investigative probe completion**, *not native safety PASS*. Two concurrent create-only commands both returned success but two distinct host veth devices simultaneously held **10.200.1.1/24**. The first explicit stop retained the other namespace identity and shared NAT state; the final stop removed both native tables. **No application traffic in race phase.**

Exact SHA standard CI **3/3 SUCCESS** (Static 49801908513, Regression 49801908429, Distribution 49801908425), **380/380 PASS**, all 372 C05-R1 baseline IDs retained. Test-only VM disposal now completes rather than waiting on guest graceful shutdown. No production networking/privilege changes.

Architecture [decision](../DECISIONS.md): current guardian and explicit lifecycle cannot guarantee safe parallel native startup, teardown, owner loss or independent resource allocation. Upstream released 1.0.2 and master PR #390 improve lock/teardown behavior but neither establishes atomic allocation/shared-table safety. **C05-R2 research CLOSED with confirmed blocker; C05 Native Safety Gate BLOCKED; production C05 parallel executor not implemented.** Keep default sequential. Do not introduce registry/recovery engine/resource scheduler/constant observer/backend patch. See [detailed C05-R2 report](C05_R2_NATIVE_LIFECYCLE_RESEARCH.md), [implementation record](C05_IMPLEMENTATION_RECORD.md) and [native guide](NATIVE_ACCEPTANCE.md). No PR/merge.

Previously inherited native AWG/proxy/composite, routing/DNS/IPv6, external users, host environment and independent security acceptance remain separate UNVERIFIED obligations. A backend-level atomic allocation/teardown/ownership contract and actual native safety verification are prerequisites to revisiting parallel VPN. No further experiment on the user's machine required for this decision.

**Testbench follow-up:** after the first R2 collision, the `race` phase now explicitly returns FAIL on duplicate/missing native subnet allocation (after ownership-checked stop) instead of merely reporting `unique=false` with phase exit 0. This test-only guard requires exact-candidate CI; it does not alter historical evidence at 21846761d0596e9eb23b95331ff400b838ac93d6.

**Final R2 replay verified:** executable SHA `1613003332057cefc6359986a7fa8f121b01ccdc` has [Native 49803949807](https://github.com/apathoid/vpn-route/actions/runs/49803949807) FAILURE with guardian phase 1 (owner-loss residue), explicit phase 0, and race phase 1 (`unique=false` for two distinct native veth interfaces assigned `10.200.1.1/24`; scenario explicitly FAIL after successful owned stops). Static 49803949713, Regression 49803950897 (380/380, original IDs 372/372), Distribution 49803949903 all SUCCESS. No infrastructure timeout or pending VM result; research is complete and native blocker confirmed. Documentation-only finalization does not change executed behavior. See [R2 report](C05_R2_NATIVE_LIFECYCLE_RESEARCH.md).
