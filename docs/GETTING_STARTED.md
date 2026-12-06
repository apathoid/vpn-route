# Getting started

## Requirements and installation

The current flake targets x86_64-linux; native integration is designed for NixOS. You need Linux network namespaces, TUN, kernel WireGuard for WG, compatible nftables, user namespaces/bubblewrap for NSS isolation, the NixOS sudo wrapper and one running vopono daemon. Other architectures and arbitrary backend versions are not verified.

Add the flake input:

```nix
inputs.vpn-route = {
  url = "github:apathoid/vpn-route";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Include the module in your nixosSystem modules with inputs in scope:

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

Replace alice with your authorized non-root user and profileDir with your absolute external directory. No users are authorized by default. Keep profiles and credentials outside the store, including symlink targets. Do not grant the helper to untrusted users. The module scopes NOPASSWD and !use_pty to its immutable helper; never disable sudo's use_pty globally.

Before migration/switch, close active applications and sessions, remove conflicting older modules or duplicate daemon declarations. Inspect `sudo nft list chain inet filter forward` and ensure your firewall is compatible; the original setup used policy drop. The module intentionally does not create or replace global firewall/NAT policy. Do not blindly add allow-all rules. Review [Nix requirements](NIX_AND_CI.md) and [security](SECURITY.md). Apply the system configuration using your usual process, e.g. nh os switch or sudo nixos-rebuild switch --flake. Then check `systemctl status vopono-daemon`.

Use the system-installed vpn-route built by that module; a separately built package with a different profileDir/store path may not match the authorized helper.

```bash
nix build github:apathoid/vpn-route#vpn-route
nix run github:apathoid/vpn-route -- --help
```

These package/help commands do not configure daemon, sudo or firewall; success is not native readiness.

## Add profiles and run an application

Use your own trusted VPN configuration exports. Copy templates from [examples](../examples/) to the external directory if helpful, replacing placeholder values locally. Profiles and credential-containing files should be private (0700 directories, 0600 files); never use Nix path literals or builtins.readFile for secrets. See [configuration](CONFIGURATION.md).

An example directory layout is:

```text
/mnt/vpn/profiles/
  wireguard/work.conf
  amneziawg/personal.conf
  proxy/provider/de.json
  routes/work-personal.json
```

```bash
vpn-route list
vpn-route check personal
vpn-route run work -- zsh
vpn-route run --isolated personal -- firefox --no-remote
vpn-route status
vpn-route stop work
```

Shared is the default, with a 30-second idle timeout after the final attachment. Stop refuses while applications are attached; an accepted stop is not proof teardown finished. Isolated runs own independent sessions. Check defaults to a temporary isolated HTTPS request, not simply server ping. Test actual routes/egress/DNS in an authorized environment. A ready marker is not a handshake.

## Optional subscription

```bash
vpn-route subscription add provider
vpn-route subscription update provider
vpn-route subscription list
vpn-route list
vpn-route check --group provider
```

Enter the HTTPS URL in the hidden prompt or pass one private URL file with `--url-stdin < private-url-file`. Never put credentials on the command line. Managed names are provider/slug; use the actual returned names. Updating/removing a subscription does not cancel active sessions. Read [subscription contracts](SUBSCRIPTIONS.md) before relying on identity, formats or composite references.

For failures, use [diagnostics](DIAGNOSTICS.md); for maturity and verification limits, see [capabilities](CAPABILITIES.md) and [status](roadmap/STATUS.md).
