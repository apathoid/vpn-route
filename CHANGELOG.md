# Changelog

## Unreleased — C01 repository bootstrap

- Import existing Python/Bash VPN runtime, tests, shell completions and synthetic examples; move source under `src/`, packaging under `nix/`, keep public CLI behavior.
- Add Nix flake with locked nixpkgs, default package/app, dev shell, regression/package/smoke checks and NixOS module. Explicit opt-in `services.vpn-route` users and profile directory replace machine-specific UID.
- Consolidate product/architecture/configuration/CLI/security/diagnostics docs, development guidance and acceptance matrix; GitHub Actions CI.
- No new VPN protocol, global VPN handling, route semantics or privileged operation. Full native verification remains pending.

## Imported baseline — 2026-11-09

- `check`: isolated HTTP(S) GET, optional shared mode, host ICMP endpoints, recursive groups, flat collision resolution, explicit PASS/FAIL and grouped color output.
- Shared lifecycle: separate attach/status/control handshake, EOF/idle handling, stop protection, no status polling keeps tunnel alive.
- Composite DoH: RFC 8484 wireformat relay, pinned IPv4 TLS, explicit upstream route, no plaintext fallback, uid/gid drop and cleanup.
- Composite proxy: one supported outbound, managed TUN, pinned endpoint and retained TLS SNI/HTTP Host, loopback DNAT compatibility. WG, AWG and proxy combinations under common two-connection policy.
- Composite DNS: dnsmasq explicit config, `--pid-file`, preflight; standalone NSS wrapper remains independent of composite resolver masking.
- Composite AWG: userspace backend, preserved obfuscation parameters, up to 4096 input CIDRs, canonical collapse, nftables interval set and batched routes. AllowedIPs coverage against union, independent manifest file binding.
- Initial CLI: recursive profiles, immutable narrow privileged helper, direct TTY, common/shared and isolated namespaces, status/gc, Bash/Zsh completion.

Prior archive reported 153 regression tests PASS; Nix build and actual VPN/firewall/DNS acceptance not performed in its verification environment. Historical audit traces and checksum lists were not imported as active spec; see STATUS for provenance and current evidence.

## Unreleased — C02 proxy subscription management

- Add manual HTTPS subscriptions, plain/Base64 URI conversion, atomic private state and unified logical proxy profiles.
- Capture selected profile/dependencies for shared digest and runtime compilation; preserve active sessions on update/remove.
- Share strict proxy contract, preserve hostname-derived authority and bind privileged check/use to captured configuration; reject unsafe manual passthrough.
- Add offline schema check and installed subscription smoke; correct Nix module assertion string context without changing sudo rules.
- Native VPN acceptance remains unverified; see roadmap STATUS.
