# STATUS — C06 native multi-VPN routing / L0 BLOCKED, L1 PARTIAL

## Current revision and product state

C01–C04 merged; C05 independent, no parallel admission from C05. Branch feature/domain-based-routing; implementation baseline/master e25fe42a4a73559064f70c3f5cc82338b4b2ecbc; starting planning HEAD 1b552f665299833e2b9181e407e28cfcb2a85901, verified identical to branch before work. User-authorized [active plan](C06_LIGHTWEIGHT_ROUTING.md) L0–L8, [matrix](../../tests/ACCEPTANCE_MATRIX.md) C06L-E01–E65, [native procedures](NATIVE_ACCEPTANCE.md) N06L-01–40 and [checkpoint](C06_ARCHITECTURE_CHECKPOINT.md). Historical strict-publication/older lightweight plans retained by history; no DNS frontend/snapshot substitute or optional public-domain Direct.

L0 execution BLOCKED: no approved native VM and necessary capabilities/binaries unavailable. Native results UNVERIFIED. L1 PARTIAL at 380dee22ff06897a2f1cbca53c2fe90563ccc18c: shared pure routing normalization/coverage, generalized DNS role validation, legacy compiler/root normalization and Nix wiring, 14 rootless tests. Proposed @host token cannot collide with legacy label direct. New manifest, actual resource allocation, protected/connected-network checks for N and all native execution paths remain incomplete. Existing executable two-VPN manifest/schema remains enforced. No production Dynamic Direct, PBR, SNAT, new host forwarding, sudo or dependencies. L2–L8 NOT STARTED.

## Evidence

Starting exact SHA 1b552f665299833e2b9181e407e28cfcb2a85901: Static [48606210342](https://github.com/apathoid/vpn-route/actions/runs/48606210342), Regression [48606210449](https://github.com/apathoid/vpn-route/actions/runs/48606210449), Distribution [48606210344](https://github.com/apathoid/vpn-route/actions/runs/48606210344) all SUCCESS. Prior 357 baseline IDs must be preserved; new tests/results and current CI require independent verification on implementation commit. Container read-only inventory and supplied synthetic evidence in checkpoint. No privileged native test, local full checkout or Nix validation performed. Prior historical results not transferred to new HEAD.

## Next action

Review partial pure-contract changes and confirm exact CI/test IDs. Obtain explicit disposable native test environment approval; execute L0 WG/AWG/sing-box, Static/Dynamic Direct, conntrack/guard and DNS privileges with independently observed packet paths. Resolve host trust boundary before Dynamic Direct production effects. Complete generalized captured-config/manifest/root and resources validation, then L2–L8 in order, gated by evidence. Preserve inherited security, REALITY, IPv6, TTY, lifecycle and native acceptance obligations. No PR/merge.
