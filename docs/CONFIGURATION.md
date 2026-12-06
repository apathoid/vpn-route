# Profile configuration

## Profile directory

```text
/mnt/vpn/profiles/
├── routes/
│   └── work-personal.json
├── amneziawg/
│   └── personal-awg.conf
├── wireguard/
│   ├── wrk.conf
│   └── example-wg.conf
└── proxy/
    ├── example-uk.json
    ├── vless-eu.json
    ├── trojan-eu.json
    ├── shadowsocks-eu.json
    ├── provider/
    │   ├── de.json
    │   └── europe/
    │       └── nl.json
    └── another/
        └── uk.json
```

WireGuard/AmneziaWG profiles contain the original configuration with a single Endpoint = hostname:port. Proxy profiles contain one sing-box outbound per file. No secrets in the Nix store. Endpoint hostname resolves to IPv4 on the host and is pinned in private temporary configuration and nftables; source profiles are not rewritten. See [examples](../examples/).

Shadowsocks defaults to TCP+UDP endpoint transport, VMess/VLESS/Trojan to TCP; override via _vpn_route.endpoint_network (tcp, udp, both) only within the validated transport contract below.

### AmneziaWG (AWG)

AmneziaWG 1.x/2.x/3.x profiles are detected by obfuscation fields Jc, S1, H1 etc. in [Interface], even under wireguard/. Alternatively put them in amneziawg/. Both support nested directories.

```bash
vpn-route list
vpn-route run provider awg-tr -- firefox
vpn-route provider/awg-tr -- zsh
```

The backend uses userspace amneziawg-go and awg setconf instead of wg/vopono's built-in WireGuard. Source .conf stays unchanged: Endpoint resolves on the host to IPv4; Address, DNS and MTU are parsed separately from awg setconf arguments (which do not accept Address = IPv4, IPv6 directly). IPv4 traffic uses AWG and UDP to the server is pinned via a /32 veth route. Host FORWARD and namespace kill switch use the same policy as WG.

Adapter restrictions: exactly one [Peer], AllowedIPs includes 0.0.0.0/0 for standalone, and covers explicit destination CIDRs for a composite split role. Namespace routing is IPv4 only; IPv6 (including Address entries) is not enabled and must not leak directly. PreUp, PostUp, Table, SaveConfig and other user hooks are rejected. Valid file/group names are arbitrary; obfuscation fields determine backend. Fields are passed unchanged; actual AWG 3.x compatibility depends on amneziawg-tools/amneziawg-go versions.

```bash
vpn-route run --isolated provider awg-tr -- \
  curl -4 --noproxy '*' --max-time 12 https://1.1.1.1/cdn-cgi/trace
```

For startup problems use VPN_ROUTE_PROBE_URL or safe privileged.log diagnostics for the failed start. Local readiness is interface/rules, not proof of remote handshake. See [diagnostics](DIAGNOSTICS.md).

### Discovery and nested groups

Recursively discover .conf under wireguard/ and amneziawg/, .json under proxy/ and routes/. These four directory names are excluded from logical names; all other relative path components become CLI arguments, at arbitrary depth.

```text
proxy/provider/de.json           → provider de
proxy/provider/europe/nl.json    → provider europe nl
wireguard/corporate/wrk.conf     → corporate wrk
wireguard/wrk.conf               → wrk
```

```bash
vpn-route run provider de -- firefox
vpn-route provider de -- firefox
vpn-route run provider europe nl -- curl https://ifconfig.me
vpn-route run corporate wrk -- zsh
vpn-route stop provider de
vpn-route list
vpn-route status
```

Slash-separated paths (provider/de) are equivalent; status and legacy TSV list show full slash names. Interactive list groups by flat full parent path and shows the profile basename. Longest match wins when a flat profile and nested profile share a prefix; use -- to separate application argv after the flat profile. Full logical names key shared sessions; provider/uk and another/uk never share one. Each component may contain ASCII letters, digits, underscore and hyphen. File and nested-directory symlinks are skipped. Discovery and completion reflect changes without rebuild. Duplicate relative paths across backend directories are errors.

### Managed proxy profiles

A subscription adds NAME/slug ordinary profiles from private XDG state, not profileDir or Nix store. Manual files are not changed. Composite uses the same logical names. A conflict with manual discovery fails rather than overwrites; corrupt subscription is omitted with diagnostics. Remove/update do not mutate captured sessions or group catalogs. Deleted composite reference is not rewritten. Explicit run escapes the reserved subscription command. See [subscriptions](SUBSCRIPTIONS.md) for identity, migration and formats.

### Native proxy options

One supported native outbound, shared strict structural contract for manual and managed. Allowed native VMess/VLESS packet_encoding (including empty), empty VLESS flow, TLS scalar/list options (versions, ALPN, ciphers, curves, handshake timeout, inline cert/key/pin), WS/HTTP/HTTPUpgrade/gRPC fields including permit_without_stream, network list, multiplex and Shadowsocks UDP-over-TCP within validated combinations. VLESS/VMess/Trojan stream transport requires TCP endpoint pin, manual QUIC requires UDP. Normal SS allows tcp/udp/both; the built-in Shadowsocks v2ray-plugin WebSocket subset is TCP-only (see [subscriptions](SUBSCRIPTIONS.md)) and does not allow independent multiplex or udp_over_tcp. Native schema validation is required for standalone. No arbitrary filesystem references, external plugins, executable/dial/routing overrides, TLS spoof/kernel acceleration, ECH (implicit DNS), non-Go TLS engines or unknown options. Not arbitrary native JSON passthrough. Actual connections for every combination are not verified.

## Composite VPN routing (experimental)

A **composite route profile** uses any two existing WireGuard, AmneziaWG or supported sing-box proxy profiles in
one vopono namespace. The route policy is independent of provider names or
profile contents. The application can use corporate subnets via one tunnel and
the remaining IPv4 internet via another. This is a distinct backend (no change
to normal WireGuard/AmneziaWG/proxy sessions).

Create `profiles/routes/work-personal.json`, using
[`examples/work-personal.json`](../examples/work-personal.json) as a template.
**The CIDRs, DNS suffixes and DNS server IPs in this example are placeholders**;
replace them with the real corporate routes and resolver. Never assume an
internal service is reachable from an inferred RFC1918 subnet. The referenced
profiles `wrk` and `mullvad/uk` must exist under `profiles/wireguard/`,
`profiles/amneziawg/`, or `profiles/proxy/` (AWG profiles are also auto-detected
under wireguard/).
Both references are logical names, not filesystem paths or provider IDs.

```bash
vpn-route list                         # work-personal  composite
vpn-route run work-personal -- firefox
vpn-route run work-personal -- npm run dev
vpn-route status                       # includes composite shared/isolated
vpn-route run --isolated work-personal -- zsh
```

**Routing contract:** `routing.default` receives all IPv4 destinations unless
a more specific `routing.rules[].destinations` CIDR selects the other tunnel.
Both VPN endpoint IPs are pinned to the namespace's veth gateway. The root
helper installs a DROP output chain before opening its host FORWARD rules;
only loopback, the two explicitly selected WG/AWG/TUN interfaces and
both pinned transport endpoints (TCP/UDP according to the profiles) are permitted. After teardown, tagged FORWARD entries are removed. A failed
connection cannot transparently fail over to the host network or the other
VPN. A tunnel interface remaining up does not imply that its remote peer is
reachable; enable `VPN_ROUTE_PROBE_URL` if remote access should gate startup.

**Split DNS:** a local dnsmasq binds to `127.0.0.1:53`, advertised to the
namespace via vopono's `--dns`. DNS suffix rules go to explicitly selected
servers through the designated VPN interface; other names use the configured
default resolvers and default VPN. DNS server `/32` routes are pinned even if
they overlap a corporate CIDR. The application is isolated from host nscd and
systemd-resolved Unix sockets by default for composite profiles; use
`--no-nss-isolate` only if you accept the resulting host DNS/NSS bypass risk.
Applications that implement DNS-over-HTTPS can bypass the suffix policy; disable
application DoH if split DNS is required. IPv6 is disabled in these namespaces.

**Supported backends in composite profiles:** any pairing of WireGuard,
AmneziaWG and the existing sing-box proxy profiles (VMess, VLESS, Trojan,
Shadowsocks). The proxy connection can be either the default route or the
explicit split route; proxy+proxy is also supported by the policy compiler.
The route compiler accepts normalized adapter metadata; the privileged runtime
selects kernel `wg`, userspace `amneziawg-go` + `awg setconf`, or a
route-managed sing-box TUN for each connection. None may install its own
routing policy or call
`wg-quick`/`awg-quick`; the composite policy owns all routing and firewall.
In composite mode sing-box runs with an explicitly configured TUN: it must
**not** install its own routes, nftables rules, or DNS hijacks. Composite
owns those exclusively and pins the proxy's upstream socket to the namespace
WAN-veth. Supported proxy inputs remain one outbound per `.json` file.
Unsafe outbound extensions such as external executables/plugins (except the explicitly supported built-in Shadowsocks subset), `detour`, `netns`,
`bind_interface`, `routing_mark`, and custom sing-box inbounds/routes are
not accepted by the composite adapter.

**Destinations limit:** up to **4096 source entries** in the
`routing.rules[0].destinations` array (previously 128). Entries may be CIDR
networks (`10.20.0.0/16`) or bare IPv4 addresses (`10.20.42.7`, treated as
`/32`). Duplicate, adjacent and overlapping networks are collapsed by
`ipaddress.collapse_addresses` before the runtime plan is written. Large
policies use an nftables IPv4 interval set to avoid thousands of filter rules;
IPv4 routes are applied with `ip -batch` to avoid thousands of processes.
The policy and generated manifest each have a 1 MiB upper bound. A list of
thousands of unrelated `/32` routes still creates that many kernel routes,
so broad CIDRs are preferable when accurate. The privileged helper independently
validates the canonical route list and maximum count.

**AllowedIPs coverage:** the route compiler can merge two adjacent destination
networks (`10.99.0.0/24` and `10.99.1.0/24`) into `10.99.0.0/23`. Both the
compiler and privileged helper validate coverage against the **union** of the
selected peer's IPv4 `AllowedIPs`, so the original separate `/24` entries are
valid and do not need to be changed. A missing portion of the merged range is
still rejected. This applies to WireGuard and AmneziaWG identically. Proxy TUN connections
support any IPv4 destination in the policy; they have no WireGuard AllowedIPs.

Composite configurations are validated as data. Shell hooks, multiple peers,
overlapping interface networks, ambiguous DNS selection, routes capturing
VPN endpoints, and destinations not covered by the selected tunnel's
`AllowedIPs` are rejected **before** network changes. AWG obfuscation is
retained without executing profile-supplied commands.
**Test/production status:** unit-level policy compilation and existing CLI
regressions can run without privileges. Network namespace + multi-WG + dnsmasq
integration requires verification on an agreed test NixOS host. Do not treat the
composite backend as production validated until a real route/DNS/leak test and
kill-switch test after stopping each tunnel have passed. In particular ensure
the corporate DNS accepts requests over the work interface and that local
NSS behaves as expected in the selected application.


### Composite proxy example (WireGuard + sing-box)

Save `profiles/routes/work-proxy.json` (a copy is in `examples/work-proxy.json`):

```json
{
  "version": 1,
  "connections": { "work": "wrk", "personal": "xeovo/xeovo-de" },
  "routing": {
    "default": "personal",
    "rules": [ {"via": "work", "destinations": ["10.20.0.0/16", "172.25.0.0/16"]} ]
  },
  "dns": {
    "default_servers": ["1.1.1.1"],
    "rules": [ {"via": "work", "suffixes": ["company.example"], "servers": ["10.20.0.53"]} ]
  }
}
```

Names, CIDRs, DNS servers and domains are examples. `xeovo/xeovo-de` is a
*profile name*, not a provider-specific code path. It resolves through the
same recursive `proxy/` profile discovery as standalone runs. Any supported
VMess/VLESS/Trojan/Shadowsocks outbound profile can be selected instead.

```bash
vpn-route run --isolated work-proxy -- zsh
# Inside the namespace:
ip -4 route get 10.20.1.2    # work WG/AWG
ip -4 route get 1.1.1.1     # personal sing-box TUN
getent ahostsv4 example.com
```

For proxy+WG or proxy+proxy policies the same schema applies; choose
`connections` and `routing.default` accordingly. Incoming proxy config
parameters (`server`, `server_port`, `uuid`/password, TLS, transport and
`_vpn_route.endpoint_network`) are compiled without hardcoded providers.

**Security/operational boundaries:** IPv4 only, two connections, one proxy
outbound per profile. No automatic `fallback direct`. Each proxy endpoint
must have its own pinned public IPv4 and port and must not overlap a split
CIDR. The namespace firewall grants host forwarding only for that endpoint's
TCP/UDP transport. DNS uses composite's `dnsmasq`, not sing-box's standalone
DNS hijack. Validated proxy payload capability is checked before network effects (see DNS requirements below); actual protocol/server support and reachability must still be verified with real DNS lookups. Do not run two independent WG peers with the same key
simultaneously: WireGuard endpoint roaming may break both, regardless of proxy.

**Validation state:** tests exercise policy compilation, root-side validation,
fail-closed firewall construction and simulated sing-box lifecycle. Locked package
and native schema evidence is recorded in [STATUS](roadmap/STATUS.md); actual
NixOS activation, sing-box TUN, handshake, DNS split and leak tests remain unverified.

### Composite AWG example

For a corporate WG profile `wrk` and a personal AWG profile stored at
`profiles/amneziawg/xeovo/tr.conf`, create
`profiles/routes/work-awg.json` by copying `examples/work-personal.json` and
changing `connections.personal` to `xeovo/tr`.

```bash
vpn-route list
vpn-route run work-awg -- firefox
vpn-route run --isolated work-awg -- zsh
```

If the AWG tunnel is the **split** tunnel rather than the default, its
`AllowedIPs` may cover only the corporate CIDRs. For the default tunnel,
`AllowedIPs = 0.0.0.0/0` is required. These restrictions apply equally to WG
and AWG. Do not put private keys in the routing policy.

## Composite split DNS: DNS-over-HTTPS (DoH)

If your proxy transports HTTPS on port 443 but ordinary DNS/53 times out, configure an **explicit DoH upstream** for public DNS. `vpn-route` keeps `dnsmasq` listening on `127.0.0.1:53` for applications and split-domain policies; a dedicated unprivileged loopback relay sends DNS wire-format requests to DoH **over the declared VPN tunnel**. No host DNS lookup is used for bootstrap.

Example: `examples/work-proxy-doh.json` (replace profile names, corporate CIDRs, domain suffix and corporate DNS IP with real values):

```json
"dns": {
  "default_servers": [
    {
      "transport": "doh",
      "url": "https://cloudflare-dns.com/dns-query",
      "bootstrap_ip": "1.1.1.1"
    }
  ],
  "rules": [
    {"via": "work", "suffixes": ["company.example"], "servers": ["10.20.0.53"]}
  ]
}
```

The DoH `bootstrap_ip` is the literal IPv4 used for the TCP connection; TLS **must** validate the domain in `url`. Choose the IP and hostname that belong to the *same DoH service*. The public DoH server is routed via `routing.default` (normally `personal`), while the corporate DNS remains restricted to `work`. The HTTP request is `application/dns-message` (RFC 8484) rather than the JSON testing API. A DoH object is also permitted in a `dns.rules[].servers` list if selected `via` and `AllowedIPs` cover its bootstrap IP.

Plain IPv4 upstreams such as `"1.1.1.1"` remain supported for backward compatibility. A suffix group must not mix plaintext and DoH upstreams, to prevent a DoH failure silently falling back to plaintext port 53. The only supported DoH scheme is `https`, with hostname validation and fixed port 443. HTTP redirects, `insecure` settings, and DNS bootstrapping via systemd-resolved are prohibited.

After installing, replace the profile's `dns.default_servers` with the DoH object and **start a fresh namespace** (`--isolated` is suitable for the initial test):

```sh
vpn-route run --isolated work-proxy -- zsh
cat /etc/resolv.conf
# Expect nameserver 127.0.0.1
dig @127.0.0.1 example.com A +time=5 +tries=1
getent ahostsv4 example.com
curl -4 --noproxy '*' --max-time 15 https://example.com/
# Also test your real internal company domain through the declared work DNS.
```

On DoH failure, name resolution fails (SERVFAIL) rather than leaking to a host/plaintext fallback. The supervisor cleans up if the DoH relay exits. `--no-nss-isolate` should not be used for composite split DNS.


### Composite DNS payload capability

For every assigned plaintext IPv4 upstream, the selected role must support UDP payload; a DoH upstream requires TCP. For validated proxy outbounds, absent network or [] means native default TCP+UDP; tcp/udp strings or lists restrict payload, both entries allow both. This is separate from outer endpoint transport (_vpn_route.endpoint_network). Compiler and independent root validator check actual captured/validated outbounds before network effects, in default and split roles. A role without assigned upstreams is not restricted by this check. TCP-only (including the built-in SS plugin) with plain DNS and UDP-only with DoH are rejected. Choose explicit compatible upstreams, without automatic policy changes or fallback. Necessary capability is not proof of actual DNS reachability or plaintext TCP fallback. WG/AWG and standalone DNS semantics are unchanged.
