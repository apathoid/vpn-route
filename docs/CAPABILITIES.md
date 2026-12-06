# Capabilities and verification boundaries

vpn-route coordinates native networking on Linux. Supported input contracts are narrower than arbitrary upstream backend configuration; a supported input is not proof that a particular server or deployment works.

| Area | Implemented scope |
|---|---|
| Platform | Locked x86_64-linux flake; NixOS module with explicit authorized users and private external profile directory |
| WireGuard | Trusted single-peer configurations; IPv4 standalone routing, composite default/split AllowedIPs requirements |
| AmneziaWG | Userspace amneziawg-go and awg setconf; detected by obfuscation fields or explicit directory; native version compatibility must be verified |
| Proxy | Single native sing-box outbound per profile: VMess, VLESS/REALITY/Vision, Trojan, Shadowsocks; safe option subset, including built-in v2ray-plugin WebSocket subset |
| Subscriptions | Manual HTTPS sync of plain or Base64 URI lists for the four supported proxy protocols; known unsupported entries classified, invalid/unknown inputs rejected; no Clash/Xray/full sing-box JSON or automatic refresh |
| Sessions | Shared by default with attachments and idle timeout, isolated per run, ordinary user argv/TTY/exit status |
| Composite (experimental) | Exactly two WG/AWG/supported proxy connections, default IPv4 tunnel plus one split CIDR policy, local dnsmasq and explicit DoH; no automatic fallback |
| Diagnostics | Local discovery/status/completion; isolated or shared HTTP(S) check, host endpoint ICMP, sequential dashboard/plain diagnostics, private last-result state and offline grouped/filtered list, optional probe and timing |

See [configuration](CONFIGURATION.md), [subscriptions](SUBSCRIPTIONS.md) and [security](SECURITY.md) for actual restrictions. IPv6 routing is not supported. Network namespaces are not filesystem, IPC or application sandboxes. Application-owned DNS (including DoH) can bypass the configured DNS suffix policy while remaining inside the namespace; disabling composite NSS isolation may also allow host resolver bypass. Separately, IPC or GUI single-instance reuse can delegate work to an already running process. If that process is outside the selected namespace, its network traffic follows its own network environment rather than the newly launched process's routing policy. This is distinct from a violation of the namespace guard. Host global VPN coexistence is not guaranteed.

## Evidence is layered

- Rootless regression fixtures exercise profile compilation, routing/guard construction, input boundaries, lifecycle/TTY/process and subscription behavior. They do not prove actual packet isolation or native privileges.
- Packaged native sing-box schema/startup fixtures exercise the actual selected binary, including synthetic feeds and local Box.Start event without a real VPN. They do not establish remote handshake.
- Nix package/module/installed smoke verifies build, evaluation and installed CLI, not actual NixOS activation.
- Actual native WG/AWG/proxy/REALITY, composite routing, DNS/DoH, egress/leak/failure, TTY/GUI, privilege boundary and cleanup require the separate native procedures.

Read [current status](roadmap/STATUS.md) for exact revisions and observed evidence, [native acceptance](roadmap/NATIVE_ACCEPTANCE.md) for outstanding procedures, and the [product matrix](../tests/ACCEPTANCE_MATRIX.md) for obligations. No independent security audit or production readiness is asserted.
