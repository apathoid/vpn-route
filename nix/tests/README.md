# Disposable C05 lifecycle guest

Test-only infrastructure adapted from C06's common/manual VM and workflow at
`8c1b2b2fbafe185614dcf5383ef8347b7b7221cb`; no domain routing changes or C06 probe imported. The real installed module,
helper and vopono daemon are used. Two synthetic WG client identities connect
to a peer in an independent guest network namespace; the peer HTTP receiver
records observed source and destination. The guest has a dedicated forward
chain with default DROP. No host networking or credentials are used.

```bash
set -o pipefail
nix build --no-update-lock-file --print-build-logs .#native-c05 2>&1 | tee c05-native.log
```

Use `--rebuild` for a fresh run if already cached. The Nix builder needs KVM.
Missing KVM is a blocker, not PASS. Manual fresh VM (discard after each run):

```bash
nix build --no-update-lock-file .#nixosConfigurations.vpn-route-test.config.system.build.vm
./result/bin/run-vpn-route-test-vm
# Inside the guest only:
vpn-route-c05-probe
poweroff
```

The probe checks the VM marker, root and virtualization before changes, and
refuses a reused guest with namespace/profile residue. It logs versions,
monotonic snapshots, independent receiver observations and native CLI exits.
Initial implementation investigates isolated and immediate sequential checks,
optional startup probe, direct guard attempt, active run with independent check,
shared reattach/idle/stop, and native create/attach/keepalive/stop.
Failure stops later dependent experiments; retain the entire log. Name removal
and successful probes are observations, not a full completion barrier. B2 WG guard admission/revocation prepared, None/composite integration and controlled native transition overlap/fault and remote identity
cases remain UNVERIFIED. No parallel product implementation. The manual guest
has no host directories or port forwards; never deploy it as a host system.

The production multi-target check additionally exercises the real sequential
coordinator without harness-side pauses between A and B. A bounded test-only
50 ms process/namespace/readiness timeline distinguishes observed native
client and guardian/helper state from command wrapper exit. It is sampling,
not proof of a complete or atomic transition.

The test user's native vopono config selects `c05-host` explicitly because the
QEMU management NIC is not the synthetic underlay. No host or product
configuration is changed. Handshake/transfer counters and live guard/routing
snapshots distinguish readiness from actual connectivity.

The guard-negative request is explicitly bound to the namespace WAN device;
merely contacting the peer's underlay IP through the intended WG tunnel is
not evidence of direct egress. The B1 loss experiment uses a pidfd for the
unique native client descended from its test wrapper and a harmless sleep
application; no network request is sent in the guard-revoked namespace.

The final conditional guardian owner-loss experiment uses the existing
isolated registration and verifies UID, ancestry, PID start ticks and
namespace inode before a pidfd SIGKILL. A test app attempts traffic only
after observed guard revocation; missing completion is UNVERIFIED, not PASS.
No residue is force-deleted. Failure stops subsequent experiments.

The automated target now boots two clean guests sequentially, one per guardian
and explicit experiment. This is intentional: a retained namespace in the
first guest must not be force-cleaned or allowed to contaminate the second.
For manual runs choose `vpn-route-c05-probe --phase guardian` or
`vpn-route-c05-probe --phase explicit` in a fresh guest. Normal lifecycle
observations never run `ip netns exec` or `ip -n` in a vopono namespace;
full in-namespace inspection is diagnostic after a failed experiment only.
Peer-side counters in the separate synthetic peer namespace remain available.
A previous intrusive observer may have contributed to the retained namespace;
repeat without observer entry before classifying this as a product defect.

Non-entering repeat: ordinary guardian scenarios and B2-WG scopes passed; owner SIGKILL blocked both tested HTTP paths but retained namespace/resources. Active explicit stop was blocked by fixture identification before fault/stop, not a native stop result. The matcher uses actual argv/comm, kernel UID, namespace identity and stable ticks rather than assuming a particular coreutils executable basename. See the [implementation record](../../docs/roadmap/C05_IMPLEMENTATION_RECORD.md) for exact tested revisions and remaining limitations. Native Safety Gate remains blocked.

C05-R2 guest phases now include `race`, independent from guardian and explicit. This runs two concurrent native create-only operations with synthetic WG keys and *no app*, then attempts ownership-checked native `vopono stop namespace NAME --json` in order. A successful sample only demonstrates one interleaving. The test runner forcibly discards guest VM via the NixOS test driver's `crash()` rather than waiting on guest graceful shutdown after failure; it is not a host poweroff and cannot be used against a non-disposable system.

Final R2 evidence: in native CI 49801908416, guardian phase status 1 due genuine owner-loss residue, explicit phase status 0 including post-SIGKILL verified native stop, and race phase status 0 **despite unsafe conflicting addresses**. Two distinct namespaces were assigned the same host-side `10.200.1.1/24` on different veth interfaces; 0 indicates successful evidence collection, not parallel safety. Native workflow intentionally finishes with FAILURE while Safety Gate remains blocked. [Detailed verified results](../../docs/roadmap/C05_R2_NATIVE_LIFECYCLE_RESEARCH.md). No further native stress should be construed as clearance without a backend contract change.

Regression guard: the `race` experiment now fails whenever the host-side native interfaces do not have one distinct allocated 10.200.x.1/24 address each, after cleanup of both owned namespaces. A non-conflicting sample remains only OBSERVED, not Native Safety Gate PASS. The historical R2 run above used an earlier observer-only variant.
