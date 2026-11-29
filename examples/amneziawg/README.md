# AmneziaWG profiles

Copy your existing AmneziaWG export (do not commit keys) to either:

- `/mnt/vpn/profiles/wireguard/<group>/<name>.conf` (auto-detection based on Jc, S1, H1, etc.)
- `/mnt/vpn/profiles/amneziawg/<group>/<name>.conf` (explicit type)

Keep `Address = 10.x.x.x/32, fdxx::.../128` as-is. The adapter selects IPv4
and uses the original obfuscation parameters, peer keys and domain Endpoint.

Security note: chmod 600 your `.conf` files. Never copy private keys into
Nix store or check them into Git. The current adapter requires one peer,
AllowedIPs containing 0.0.0.0/0 for standalone profiles (for a composite split role, explicitly covered CIDRs are allowed), and does not configure IPv6 routing.

Example:

```bash
vpn-route list
vpn-route run --isolated xeovo-awg xeovo-awg-tr -- \
  curl -4 --noproxy '*' --max-time 12 https://1.1.1.1/cdn-cgi/trace
```
