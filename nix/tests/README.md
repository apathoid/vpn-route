# Disposable native network test guest

This is development-only infrastructure for C06 L0 and later native acceptance.
It uses the repository's locked nixpkgs, the actual NixOS module and the same
sing-box package selection as the product. No change to production runtime,
sudo grants, firewall or services. The probes use real kernel WireGuard and userspace AmneziaWG
and native dnsmasq/nftables/iproute2, not mocked calls.

## Automated first run (preferred)

On an x86_64 Linux machine with Nix flakes and working KVM, from the checkout:

```bash
nix build --no-update-lock-file .#native-c06 --print-build-logs 2>&1 | tee /tmp/vpn-route-native-c06.log
```

Use Bash with set -o pipefail if checking the pipeline exit status. The
derivation is opt-in: ordinary flake check does not build the native test.
A successful cached build is not a new experiment; use --rebuild to request
a fresh run. The Nix daemon/builder (not just the interactive user) must have
access to KVM. Inspect the error if not available; do not broaden permissions
or use sudo on the host as a workaround. The separate experimental Native VM
workflow attempts this test on GitHub Actions for test/flake changes and
manual dispatch. A missing KVM device or builder access is a failure, not
a native PASS; the existing distribution and regression jobs are unchanged.

## Interactive guest

```bash
nh os build-vm .#vpn-route-test --run
```

Alternatively build the explicit flake VM output:

```bash
nix build --no-update-lock-file .#nixosConfigurations.vpn-route-test.config.system.build.vm
./result/bin/run-vpn-route-test-vm
```

The guest has root console autologin, a temporary disk, a Nix store image,
no shared host directories or forwarded ports, restricted QEMU user network.
Never use this configuration as a real host system. Inside the VM:

```bash
vpn-route-native-probe
vpn-route-native-probe --backend awg
# Experimental sing-box and mixed modes:
vpn-route-native-probe --backend wg-proxy
vpn-route-native-probe --backend proxy-wg
vpn-route-native-probe --backend proxy
vpn-route-native-probe --backend awg-proxy
vpn-route-native-probe --backend proxy-awg
vpn-route-native-probe --backend proxy3
vpn-route-native-probe --active-flows
vpn-route-dns-privilege-probe
vpn-route-direct-probe
poweroff
```

The probe refuses to run without root, a test guest marker and QEMU/KVM
detection. All networking is in three unique guest namespaces, with two veth
pairs and freshly generated synthetic keys. It neither needs external network
access nor edits the guest's global routing/firewall. It terminates owned
processes and deletes owned namespaces on ordinary failure; discard the guest
after interruption or failed cleanup. Do not copy real profiles into the guest.

## Evidence and boundaries

Pair modes use the same two-direction test topology. The proxy3 mode adds a
third real TUN and independently DNS-learned destination/table; it also
checks the third direction still works after the second route is removed. AWG starts four foreground
amneziawg-go processes with globally unique UAPI names and non-default
synthetic obfuscation parameters, waits for link/UAPI readiness and checks
process and socket cleanup. Proxy modes use real sing-box Shadowsocks servers,
product-shaped system-stack TUNs without native route automation, and explicit
server-side source binding. Proxy receiver source is not the client TUN source.
Mixed modes test both role orders; the automated test runs all modes sequentially
and reports all failures. These are experiments, not production guard tests.
The WG probe checks default TCP/UDP via peer A, a real DNS answer populating a
namespace-local nftset, dynamic PBR and scoped SNAT via peer B (both peers
report observed source IP and independent receive counters), then selected
route removal with no packets at either receiver. It also checks cleanup.
The final guard is a narrowly scoped experiment, not the production guard.
dnsmasq runs as root in this probe; no production capability/drop claim.
The tunnel probe does not exercise vopono. A separate Direct probe uses the
actual vopono daemon and unprivileged client, a synthetic uplink/receiver,
native vopono NAT and test-only host/namespace firewall rules. It deliberately
removes its namespace guard to demonstrate the risk of delegated host transit;
never run this on a real host or real uplink. Fresh disposable VM required.
The second Direct phase adds a real WG default, separate marked Direct table
and same-set final guard, and exercises individual guard/classifier/route
failures, bound WAN TCP, host-local live listener denial, host DNAT denial,
and persistent TCP/UDP in both direction changes with receiver source counters. This is an experimental candidate, not production
authorization or proof of all host/namespace failure combinations. WG/AWG passed manual and automated runs; all seven pair modes passed native CI
on c7e7ffeb537ae3927c74fe695e03c22815d47c85. The three-proxy mode passed native CI on 8c0648e78d82509c66f607e5f296174ae76da549
(overall run failed only at Direct setup). The active-flow mode keeps TCP/UDP
sockets open across policy changes in both directions. The DNS privilege
probe records daemon/child credentials and actual UDP/TCP nftset publication;
ordinary application capabilities are checked separately. Both probes passed native CI on 2230201d1649cb92664276b6955b02c2f73782b9.
Foreground-drop dnsmasq and its observed TCP child had UID/GID 65534 and
CAP_NET_ADMIN only effective/permitted; full bounding/no-new-privs hardening
is not yet proven. Static vopono Direct reachability passed; the negative
single-guard removal test reproduced unsafe unlisted Direct. The integrated
Direct candidate and active Direct changes, IPv6, production lifecycle,
actual admission and full native matrix remain unverified.

Report the exact commit, command, full test output, kernel/tool versions
and success/failure; the synthetic logs contain no real credentials.
See [C06 plan](../../docs/roadmap/C06_LIGHTWEIGHT_ROUTING.md) and
[native acceptance](../../docs/roadmap/NATIVE_ACCEPTANCE.md).
