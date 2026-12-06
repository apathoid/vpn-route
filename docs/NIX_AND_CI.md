# Nix, installation and CI

## Flake outputs

- packages.x86_64-linux.{default,vpn-route}: CLI, immutable helpers and shell completion.
- apps.x86_64-linux.{default,vpn-route}: CLI entrypoint.
- devShells.x86_64-linux.default: Python, Bash, coreutils, ShellCheck, Git, curl and OpenSSL.
- checks.x86_64-linux: package, regression, module, proxySchema, smoke.
- nixosModules.{default,vpn-route}: aliases of one NixOS module using system pkgs (inputs.nixpkgs.follows = "nixpkgs" is possible).

The lock pin was taken from the Role Orchestrator reference and must not be changed arbitrarily to pass builds. Native compatibility of particular vopono, sing-box, amneziawg-tools and amneziawg-go versions requires separate verification. The flake targets x86_64-linux; the module does not impose an architecture list, but other architectures are unverified.

## NixOS requirements

Enable as described in [getting started](GETTING_STARTED.md). services.vpn-route.enable defaults false; users defaults to no authority and requires an explicit nonempty non-root username list when enabled; profileDir defaults /mnt/vpn/profiles, absolute path outside store. A string-prefix check cannot detect a symlink target inside the store: administrator must keep data external. Installed package and sudo rule must match the same store path. Use exactly one vopono-daemon; remove conflicting declarations. Migration from old local module no longer assumes UID 1000. Close active sessions before switch/restart; do not use independent modules concurrently.

Requires daemon, NixOS sudo wrapper /run/wrappers/bin/sudo, Linux network namespaces, TUN, kernel WireGuard for WG, user namespaces/bubblewrap for NSS isolation and nftables. Inspect `sudo nft list chain inet filter forward` (original chain policy drop). Module deliberately does not impose global nftables/firewall/NAT policy. If chain absent or overridden by another firewall, do not enable tunnels before agreed compatible configuration; never blindly allow all.

Package-only installation supports build/help/completion, not ready tunnel execution without equivalent daemon/sudo/firewall setup. Default package profileDir matches historical default; module may build a different derivation. VPN_ROUTE_PROFILE_DIR comes from wrapper rather than a CLI option; VPN_ROUTE_*_BIN is not a public extension API.

Subscription modules are immutable Nix linkFarm entries; runtime uses Python stdlib, existing curl, sing-box and packaged CA bundle. No runtime downloads, new NixOS options, sudo authority or service units for subscription sync.

## Native sing-box selection and evidence

nix/sing-box.nix is the single backend selection used for both wrapper and proxySchema. Locked 1.14.4 receives exact upstream REALITY backport [39501357a](https://github.com/SagerNet/sing-box/commit/39501357a); >=1.14.5 uses native nixpkgs package, older versions rejected. This is intentionally a common package requirement even for WG/AWG-only use; no arbitrary historic nixpkgs compatibility guarantee. On 1.14.4 exact forced-direction reverse dry-run after downstream patches detects already applied fix; otherwise patch without fuzz then mandatory reverse check. Incompatible partial source is rejected. Lock unchanged.

With nixpkgs.follows actual version changes: alternative evaluation pin 60b0e9b47256a75be59276a980d97f222abafe73 selected 1.14.7 and evaluated module derivation (CI 47386715870); not an alternative build/handshake result. Offline native fixture covers manual options, batch schema (including invalid non-final outbound), inline TLS cert/pin/client cert/key using ephemeral synthetic OpenSSL key material, negative path fixtures, native Box.Start event without TUN/remote endpoint and 454-entry workload. None of these verifies remote handshake.

## Local and CI checks

```bash
nix develop
bash scripts/check-static.sh
bash scripts/check-regression.sh
bash scripts/check.sh
nix flake check --no-update-lock-file --print-build-logs
nix build --no-update-lock-file .#vpn-route
nix run --no-update-lock-file .#vpn-route -- --help
```

Without Nix: Linux/PTY, Python 3, Bash, Git, standard coreutils, curl and OpenSSL. See [scripts](../scripts/README.md) for precise scopes, source-only Nix check and validator limits. Local aggregate requires both static and full unittest discovery. Package writeShellApplication enforces ShellCheck, with existing narrow SC2016 exception for root helper; do not suppress additional warnings without reason.

| Workflow | Job | Scope |
|---|---|---|
| [Static checks](https://github.com/apathoid/vpn-route/actions/workflows/static.yml) | static | Python 3.12 ordinary Linux; AST/Bash/JSON and documentation checks |
| [Regression](https://github.com/apathoid/vpn-route/actions/workflows/regression.yml) | regression | Python 3.12 ordinary Linux; full rootless unittest |
| [Distribution](https://github.com/apathoid/vpn-route/actions/workflows/distribution.yml) | nix-distribution | locked Nix flake check, public package build, app help and lock integrity |

Independent push, pull_request and manual dispatch; no path filters, secrets or privileged VPN tests. Distribution retains all five checks: package build, full Nix regression with source-only static checks, module evaluation (immutable helper/authorization/scoped !use_pty/daemon), actual packaged native proxySchema, installed smoke (help/list/update --all/completion, no XDG state, Bash/Zsh artifacts). Lock comparison executes even after earlier failures if checkout succeeded. Actual Nix check does not start real VPNs or change host firewall. Installed CLI success is distinct from unit tests, actual system switch and native tunnel acceptance. See [STATUS](roadmap/STATUS.md) for exact evidence and [native acceptance](roadmap/NATIVE_ACCEPTANCE.md).

Optional [subscription benchmark](../scripts/README.md#optional-subscription-benchmark) is not a CI gate. It uses synthetic URI labels/UUIDs, actual packaged sing-box schema, temporary state and no network/credentials; measures conversion/identity/validation/publication/discovery/completion and memory. No threshold or promise from historical performance data.

### Check presentation and comparison evidence

Rich is included in the unprivileged Python CLI and locked Nix regression environment, not privileged helpers. Ordinary non-Nix regression CI installs the pinned Rich version; local rootless checks require it. Existing Regression runs deterministic rendering assertions and captures actual SVG/text frames. Optional comparison accepts a full baseline commit SHA through the workflow_dispatch input `benchmark_baseline` or a push commit message line `benchmark-baseline: FULL_SHA` (validated as 40 lowercase hex digits); no feature-branch-specific workflow. Retain the explicit commit-message directive so a requested comparison can accompany a reviewed implementation push even when manual dispatch is unavailable through the repository connector. Ordinary pushes without that directive do not run the benchmark. C04R.2 compares against its remediation baseline using the same existing benchmark. The comparison uses synthetic manual, managed, mixed and composite catalog state, mocked network, three-run medians and 30-frame render medians. Captures/JSON are uploaded as artifacts, not private logs or permanent fixture snapshots. No invented latency threshold.
