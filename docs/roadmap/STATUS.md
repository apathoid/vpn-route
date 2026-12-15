# STATUS — C05-R1 partial (Native Safety Gate blocked)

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

Historical exact CI/test counts and source refs in implementation record. New candidate CI/native execution still needs exact-HEAD verification. Test guest kernel 6.18.60, vopono 1.0.1, WG tools 1.0.20260223, AWG tools 3.1.20260812, sing-box 1.14.4, iproute2 7.2.0, nftables 1.1.7. Actual installed user's host versions not checked.

## Native research and decision

Source-supported: eight connections/UID and 32 total; non-atomic subnet selection and native shared NAT/bridge lifetime; same-UID reuse not exclusive reservation. Actual VM verifies synthetic WG receiver paths and that CLI/client exit is not a complete resource barrier. Third run retained a namespace despite successful sequential checks, but observer entry can itself trigger native unaccounted-process preservation. Treat as a confounded observation; do not call it a proven production defect. Non-entering repeat and independent fresh explicit guest are next. VM/KVM works in GitHub Actions; user-host execution is not required for these controlled experiments. Authorization is for disposable guests only.

Current decision C (insufficient evidence for minimal safe coordination): retain guardian runtime; no production coordination or parallel executor. No persistent registry, recovery engine, resource-aware scheduler, continual production observer, backend patch or privilege expansion. B1/B2 explicit and owner-loss experiments are conditional; no automatic assumption of safety or permanent impossibility.

## Current acceptance and next action

C05R1-E01–E09 rootless evidence on tested SHA; E10 adapter evidence only, interactive ZLE open. E11–E16 actual testbench infrastructure, guest, backend versions observed; E17/E18/E24 partial native observations as above. E19/E20/E22/E23 unverified until experiments; E21/E25 partial decision/blocker. E26/E27 confirmed by diff. E28 guest commands executable; E29/E30 exact candidate evidence and review still required. C05-E52/E53/E72 remain incomplete; no native concurrency/benchmark PASS.

Run [native-c05](../../nix/tests/README.md) in GitHub Actions; separate clean guardian and explicit phases, no observer entry in normal native transitions. Preserve failures, never force-delete uncertain resources. Compare non-entering observation with prior run, evaluate explicit persistence and owner loss. If evidence supports a minimal approach, propose it for independent review; otherwise record blocker, not parallel acceptance. No PR/merge or default increase.

Inherited real NixOS/native connectivity/egress, AWG/sing-box (REALITY included), composite route/DNS/DoH, TTY/GUI, firewall failure/cleanup, actual privileges and independent security audit remain UNVERIFIED/PARTIAL as applicable (A09–A14, A25–A27, A30); global VPN/NetworkManager coexistence and crash/reload remain open. Preserve C01–C04 IDs, R01–R59 and all remediation evidence. Rootless results are not packet proof. See [native acceptance](NATIVE_ACCEPTANCE.md).
