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

## Add one standalone profile and run an application

Start with one trusted WireGuard configuration. From a repository checkout, use the [WireGuard structure example](../examples/wireguard/wrk.conf.sample) if needed. The sample contains placeholder keys, an example endpoint and example network settings; it is **not** a working VPN configuration. Replace them locally with values from your trusted export, or use that export directly. Never place real credentials in Git, Nix path literals or builtins.readFile. See [configuration](CONFIGURATION.md).

In the following commands, use the same external profileDir as your NixOS module. Ensure the directory is writable by the authorized user. Run as that user, not root. These Bash examples require GNU coreutils with `cp --update=none-fail` support. Use a trusted profile directory. They refuse an existing destination (including symlinks); they do not change existing directory permissions. If a block fails, stop: do not edit the destination as a newly created sample. Use your existing profile or choose a new name and adjust the subsequent commands.

```bash
profile_dir=/mnt/vpn/profiles
(
  umask 077
  mkdir -p "$profile_dir/wireguard" &&
    cp -T --update=none-fail -- examples/wireguard/wrk.conf.sample "$profile_dir/wireguard/work.conf" &&
    chmod 600 "$profile_dir/wireguard/work.conf" &&
    printf '%s\n' 'New work.conf created; edit it privately using your real export.'
)
```

The target wireguard/work.conf becomes logical profile `work` (the backend directory and .conf extension are omitted). For other backends, place trusted AWG .conf under amneziawg/ or supported single-outbound proxy .json under proxy/; see the [profile reference](CONFIGURATION.md). A .sample suffix is not discovered.

```bash
vpn-route list
vpn-route check work
vpn-route run work -- zsh
# Exit the launched shell before stopping the shared session.
vpn-route status
vpn-route stop work
vpn-route run --isolated work -- zsh
```

Shared is the default, with a 30-second idle timeout after the final attachment. Stop refuses while applications are attached; an accepted stop is not proof teardown finished. If the idle session already expired, there is nothing to stop. Exit the isolated shell to release its independent session. Check defaults to a temporary isolated HTTPS request, not simply server ping. Test actual routes/egress/DNS in an authorized environment. A ready marker is not a handshake.

For GUI applications, verify that the actual network process is in the selected namespace. A single-instance application may forward a launch request via IPC to an existing process outside that namespace; vpn-route does not isolate IPC or prevent such reuse universally.

## Optional composite profile

Only after a standalone profile works, add a second, distinct trusted WireGuard export as wireguard/personal.conf (use the same sample structure if helpful, but use the second connection's real settings, a distinct endpoint (IPv4/port pair) and non-overlapping interface network). The resulting logical names are work and personal. The existing [composite template](../examples/work-personal.json) initially references wrk and mullvad/uk; adapt a private copy rather than modifying the example in the checkout:

```bash
(
  umask 077
  mkdir -p "$profile_dir/routes" &&
    cp -T --update=none-fail -- examples/work-personal.json "$profile_dir/routes/work-personal.json" &&
    chmod 600 "$profile_dir/routes/work-personal.json" &&
    printf '%s\n' 'New work-personal.json created; adapt this private copy.'
)
```

Only after successful creation, in that new copy, replace the connections field with the following excerpt (not a complete JSON document):

```json
{
  "connections": {
    "work": "work",
    "personal": "personal"
  }
}
```

Keep the other required top-level fields (version, routing, dns). Replace example split CIDRs, DNS suffixes and upstream addresses with your actual policy. The default tunnel's AllowedIPs must cover all IPv4 destinations and the split tunnel must cover the selected CIDRs and DNS upstreams. Verify the policy against [configuration](CONFIGURATION.md), including DNS requirements, before using it. Do not assume the sample private addresses are reachable.

```text
/mnt/vpn/profiles/
  wireguard/work.conf       # work
  wireguard/personal.conf   # personal
  routes/work-personal.json # work-personal
```

```bash
vpn-route list
vpn-route check work-personal
vpn-route run --isolated work-personal -- zsh
```

Test both routes and DNS separately; a single HTTP check cannot prove the whole composite policy. Composite routing is experimental and native acceptance is separate.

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
