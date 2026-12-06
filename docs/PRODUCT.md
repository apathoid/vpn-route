# Product concept

vpn-route coordinates existing Linux applications in a network environment with an explicit VPN policy. The user selects a profile, sharing mode and command; the native backend owns the VPN protocol. This environment is not an OCI container, VM or code-execution sandbox.

## Goals

- Avoid switching the global VPN or configuring every application for a separate proxy.
- Provide a stable provider-agnostic CLI using configuration contents and backend type, not service/profile names.
- Support shared namespaces for cooperating applications and isolated namespaces for independent runs. Preserve argv, exit status, stdin/out/err and TTY; applications remain ordinary user processes.
- Declaratively select a default VPN and split VPN by IPv4 CIDR and DNS suffix, without duplicating keys in the policy.
- Report errors transparently and distinguish network environment readiness, endpoint reachability and application requests.
- Install through a reproducible Nix flake and explicitly enabled NixOS module; profiles remain mutable/private.

## Backend-first

Delegate namespace creation and ownership to vopono, VPN protocols to native backends, packet filtering to nftables, routing to iproute2 and DNS suffix selection to dnsmasq where possible. vpn-route owns their integration, profile selection, shared/isolated lifecycle, minimal privileged boundary, safe routing and observable diagnostics. Do not hide native limits or design a universal VPN engine or new virtualization layer without a concrete need.

## Non-goals and current limits

- Not a global host VPN or bypass of host network policy; operation during global VPN, route or firewall changes is not guaranteed.
- Not a complete sandbox: the NSS mount wrapper does not isolate filesystems, IPC, GUI, sockets or other processes.
- No VPN account/key management or automatic provider configuration downloads. Manual HTTPS proxy subscription sync is an additional profile source, not a new backend, service, timer, failover or provider-specific registry.
- No automatic direct/other-tunnel fallback, arbitrary hop count or multi-hop. Composite is exactly two connections and one split CIDR group.
- Not an IPv6 VPN solution; no claim of compatibility with arbitrary vopono/sing-box/AWG versions or native options.
- A ready marker does not guarantee remote reachability. No privacy/security guarantee beyond explicitly verified boundaries.

See [configuration](CONFIGURATION.md), [architecture](ARCHITECTURE.md), [security](SECURITY.md), [subscriptions](SUBSCRIPTIONS.md) and the [acceptance matrix](../tests/ACCEPTANCE_MATRIX.md).
