# vpn-route

**Run individual applications through a VPN without rerouting your entire system.**

[![Static checks](https://github.com/apathoid/vpn-route/actions/workflows/static.yml/badge.svg)](https://github.com/apathoid/vpn-route/actions/workflows/static.yml)
[![Regression](https://github.com/apathoid/vpn-route/actions/workflows/regression.yml/badge.svg)](https://github.com/apathoid/vpn-route/actions/workflows/regression.yml)
[![Distribution](https://github.com/apathoid/vpn-route/actions/workflows/distribution.yml/badge.svg)](https://github.com/apathoid/vpn-route/actions/workflows/distribution.yml)

vpn-route is a Linux CLI that launches existing applications in a network namespace with an explicitly selected VPN routing policy. It coordinates vopono and native WireGuard, AmneziaWG and sing-box backends rather than implementing VPN protocols itself. Your applications remain ordinary user processes, with their original terminal, arguments and exit status.

## What it provides

- **Per-application routing:** choose a profile without switching the host's default route.
- **Shared or isolated sessions:** reuse an active namespace for related applications, or create an independent tunnel for one command.
- **Native backends:** WireGuard, userspace AmneziaWG and supported VMess, VLESS (including REALITY), Trojan and Shadowsocks configurations.
- **Experimental composite routing:** two connections, one default IPv4 route, explicit split CIDRs and DNS/DoH policy.
- **Manual proxy subscriptions:** synchronize HTTPS plain/Base64 URI feeds on demand, then use their managed profiles through ordinary commands. No background updates.
- **Familiar CLI:** dynamic profile discovery, status, sequential check dashboard, offline last-check results, stop, gc and Bash/Zsh completion.

## How it works

Conceptual overview, not an exact call graph:

```mermaid
flowchart TD
    U[Application command and profile] --> R[vpn-route]
    R --> M{Shared or isolated}
    M --> N[Linux network namespace via vopono]
    N --> B[Native VPN backend or composite policy]
    N --> A[Application with original TTY and user identity]
    B --> V[Selected VPN endpoints]
```

The product is designed to enforce scoped IPv4 routing and fail-closed guards. This is network isolation, **not** an application, filesystem or IPC sandbox. Real tunnel, firewall, leak and privileged-boundary acceptance is separate from regression/schema evidence; see [capabilities](docs/CAPABILITIES.md) and [current status](docs/roadmap/STATUS.md).

## Quick start on NixOS

Add the input to your system flake:

```nix
inputs.vpn-route = {
  url = "github:apathoid/vpn-route";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Include the module and explicitly authorize your own non-root user (replace alice):

```nix
modules = [
  inputs.vpn-route.nixosModules.default
  {
    services.vpn-route = {
      enable = true;
      users = [ "alice" ];
      profileDir = "/mnt/vpn/profiles";
    };
  }
];
```

Before switching, stop active sessions and remove conflicting old modules/daemons. A compatible nftables forward chain, vopono daemon and scoped sudo authorization are required. Follow the [installation guide](docs/GETTING_STARTED.md); keep real profiles outside Git and the Nix store. Package-only installation is not configured native integration.

After setup and adding the private standalone profile `work` as described in the installation guide:

```bash
vpn-route list
vpn-route check work
vpn-route run work -- zsh
# Exit the shared shell first.
vpn-route status
vpn-route stop work
vpn-route run --isolated work -- zsh
```

Optional proxy subscription (the URL is entered privately):

```bash
vpn-route subscription add provider
vpn-route subscription update provider
vpn-route list
vpn-route run provider de-reality -- firefox
```

Use names actually returned by list. See [subscriptions](docs/SUBSCRIPTIONS.md) for supported formats and limitations.

## Documentation

Start with the [documentation index](docs/README.md), [configuration](docs/CONFIGURATION.md), [CLI](docs/CLI.md), [security boundaries](docs/SECURITY.md) or [troubleshooting](docs/DIAGNOSTICS.md). Synthetic profile templates are in [examples](examples/). The [roadmap](docs/roadmap/README.md) records current progress and historical evidence, not a production-readiness guarantee.

Contributing: [development guide](CONTRIBUTING.md), [agent contract](AGENTS.md), [changelog](CHANGELOG.md).

License: [GNU General Public License, version 3](LICENSE).
