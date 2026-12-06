# Proxy subscriptions

A subscription is an additional source of ordinary sing-box proxy profiles, not a VPN backend. Synchronization is explicit and manual, without sudo, a daemon/timer or a NixOS rebuild. Existing installation and authorization requirements still apply to tunnel execution.

## Commands

~~~sh
vpn-route subscription add provider
vpn-route subscription add provider --url-stdin < private-url-file
vpn-route subscription add provider --user-agent 'CUSTOM_USER_AGENT'
vpn-route subscription list
vpn-route subscription update provider
vpn-route subscription update --all
vpn-route list
vpn-route run provider de-reality -- firefox
vpn-route run --isolated provider/de-reality -- curl https://example.com/
vpn-route check --group provider
vpn-route subscription remove provider
~~~

A subscription name is 1–64 ASCII characters: a letter/digit first, then letters, digits, hyphens or underscores. Enter the URL through a hidden terminal prompt or explicit stdin (one URL, no additional nonempty lines); use a private 0600 file for stdin. Never put the URL in argv or shell history. Failure to read privately is an error. Optional User-Agent is validated and stored privately. List shows name, profile count, last success, last attempt and safe result, never URL or UA. Invalid state is reported with nonzero status. Duplicate add or update/remove of an unknown name fails. To change URL/UA, remove then add again (names may change); no edit or separate subscription status command. Update --all is sequential, continues after independent failures and returns nonzero if any fail; an empty collection succeeds. List/help/completion/remove do not fetch feeds.

## Source formats, transport and conversion

| Format/protocol | Support |
|---|---|
| Plain URI list | Yes |
| Standard or URL-safe Base64 URI list | Padded or unpadded |
| VLESS | UUID, TLS, uTLS, REALITY, Vision, supported transport |
| VMess | Base64 JSON v2, TLS and supported transport |
| Trojan | TLS and supported transport |
| Shadowsocks | SIP002 and legacy Base64 URI, built-in v2ray-plugin WebSocket subset below |
| Clash/Mihomo, Xray, full sing-box JSON | No |
| Known unsupported schemes: hysteria/hysteria2/hy2, tuic, ssr, socks/socks5, wireguard, anytls | Explicit unsupported counts; unknown scheme or invalid entry is fatal |

The bounded Python stdlib converter accepts TCP/raw, WebSocket, HTTP/H2, gRPC and HTTPUpgrade within the common runtime contract. No imported routing, DNS, TUN, selectors, nested downloads or external converters. Empty feeds and feeds without supported entries fail rather than delete all profiles. Native schema checks verify structural/protocol semantics, not connectivity.

Conversion has three outcomes: supported, explicitly recognized unsupported, and invalid. Invalid includes unknown critical parameters, unsafe dial/security options, malformed entries, ambiguous duplicates and unexpected failures, and rejects the whole synchronization. Known wholly unsupported protocols are checked against a limited envelope, not fully parsed. For recognized unsupported capabilities of supported protocols, required endpoint/auth and parsed options are validated before skipping. Supported outbounds receive structural and native schema checks. Skip reasons are safe aggregate counts, never persisted entries. Parsed skipped identities and their known credentials are transient (see identity and security below). All-unsupported failure is distinct from empty/malformed input and includes aggregate reasons. No partial merge with the previous snapshot, skipped registry or fuzzy matching.

### TLS, REALITY and URI normalization

For VLESS share links, ordinary TLS defaults fp to chrome when absent; REALITY requires fp and pbk, absent sni inherits the hostname, sid may be absent/empty. The REALITY-specific spx option (including nonempty SpiderX path) is ignored: Xray fallback crawler behavior is not reproduced by sing-box and is not required for successful REALITY authentication. Equivalent URI outbound, digest and logical name remain unchanged. Absent/empty pqv is accepted; nonempty pqv is rejected with `REALITY post-quantum verification (pqv) is not supported` because extra ML-DSA-65 verification cannot be silently disabled. Other options, duplicate parameters and malformed values are validated. Explicit empty packetEncoding is preserved. These defaults do not automatically apply to VMess JSON or Trojan. Manual JSON can use QUIC; the URI converter cannot.

A VLESS/Trojan WebSocket URI may have a redundant path outside the query only when the nonempty query path exactly equals it after single decoding. Decode URI path as URI (literal + retained), query once through the query parser. No fallback to URI path, repeated decoding or normalization of dot segments, case or trailing slash. Conflict, missing query path, malformed escapes, duplicate query parameter or extra path for another transport are fatal. Equivalent forms produce the same outbound, identity and digest.

### Shadowsocks plugin subset

SIP002 `plugin=v2ray-plugin%3Btls%3Bhost%3Dws.example%3Bpath%3D%2Fws%3Bmux%3D0` maps to a native Shadowsocks outbound with plugin v2ray-plugin, canonical plugin_opts and network tcp. It is built into sing-box, not an external executable. Ordinary SIP002/legacy SS is unchanged; legacy URI query extensions are unsupported.

| Option | Semantics |
|---|---|
| mode | websocket by default; quic/hysteria2 recognized but unsupported |
| tls | Presence flag, verified TLS; source default host for SIP002, explicit host required for manual native TLS |
| host | ASCII hostname/IPv4, no port; default cloudfront.com for non-TLS and SIP002 |
| path | Starts with /; default /, no whitespace/control characters or fragment; valid percent escapes remain part of the path |
| mux | 0 disables native wrapper, 1 (default) enables; values >1 unsupported, not interpreted as connection counts |

SIP002 TLS without host materializes host=cloudfront.com to preserve both source HTTP Host and TLS SNI. Manual/root native JSON remains strict: TLS without explicit host would not preserve both authorities under IP pinning. Canonical options are ordered and equivalent defaults normalized. One URI percent-decoding pass; at most one trailing separator is allowed. Empty intermediate keys, extra trailing separators, backslash escaping, embedded equals, duplicates and ambiguous values are rejected. Limits: 4096 bytes and 16 options. Unknown keys and unsafe options are fatal. No server mode, custom certificates/keys, TLS bypass, dial/bind overrides or arbitrary executables.

Recognized obfs-local/simple-obfs, known unsupported transport/fast-open/mux variants and source-only fastOpen, loglevel (debug/info/warning/error/none or empty, case-insensitive), disableAccessLog are classified as unsupported, not discarded. fastOpen/disableAccessLog have restricted presence-flag forms. Separate transport password is accepted only for recognized unsupported hysteria2 plugin mode, used transiently for secret checks, not persisted; WebSocket password is rejected. Manual/root parser rejects source-only extensions and all unsupported outcomes. Native plugin outbound and endpoint permissions are TCP-only; separate multiplex and udp_over_tcp combinations are not supported. Application UDP is blocked. No automatic DNS conversion or fallback.

## Fetch and schema validation

HTTPS with packaged CA trust and hostname verification, maximum five same-origin redirects, overall fetch deadline 30 seconds, 8 MiB payload, up to 4096 URIs and 64 KiB per entry. No HTTP/cross-origin redirects, proxy environment, curl config file or automatic retries. Fetch uses ordinary caller networking; URL is sent to curl via stdin, not argv. No endpoint DNS resolution or VPN probes during synchronization.

Native offline schema validation runs after individual structural checks, in batches up to 64 independent outbounds and 512 KiB, unique synthetic tags and a separate overall 60-second deadline. A native batch failure identifies a range, not necessarily the exact failing entry. See [diagnostics](DIAGNOSTICS.md).

## Private state, identity and publication

Storage: `$XDG_STATE_HOME/vpn-route/subscriptions/<SHA256 canonical profileDir>/<NAME>.json` (default ~/.local/state). Managed directories 0700, JSON and locks 0600. One JSON contains URL, UA, safe timestamps/result and normalized outbounds. Only last known good profiles and metadata are retained, not raw feeds. Do not copy state into Git, Nix store, public logs or unprotected backups.

Writer lock covers fetch/parse/check/publish/remove for one subscription; others are independent. Readers open a complete JSON without waiting for fetch. Atomic replacement publishes the complete snapshot. Failure before replacement leaves profiles intact; existing state may receive safe failure metadata. Failed fsync after replace/unlink means the change occurred with unconfirmed durability. No history or background cleanup.

### Stable logical names

Labeled identity is [label, protocol, server, str(port)]; unlabeled is [protocol, server, str(port)]. Endpoint is the normalized source host/port, not DNS resolution, runtime pin, auth values, transport or entry index. Distinct endpoints may share a label/protocol. Exact duplicate identity rejects the whole sync, even for identical outbounds. A retained identity keeps its slug through credential, TLS or transport changes, reordering and legacy upgrade. Source host/port, label or protocol change means remove+add. Slug base is label if present, otherwise the protocol/endpoint fallback; safe ASCII normalization and deterministic hash suffix resolve collisions. All previous slugs are reserved for the current transaction, including removed identities. New identities cannot inherit an old slug within that update. Names can reappear in later transactions; no tombstone registry or fuzzy matching. Added/removed counters use effective identity.

Parsed unsupported capabilities use the same identity: a new endpoint with the same label can be skipped, but retained identity becoming unsupported or any supported/skipped or skipped/skipped duplicate causes atomic failure and preserves last known good. Disappearance of an old endpoint and arrival of a different unsupported one is ordinary removal. Wholly unsupported protocols are outside matching. No partial old snapshot merge. Public-name checks include transient parsed skipped auth values.

Managed profiles are NAME/slug and appear in normal list/run/check/completion. Manual bytes are never changed. Exact collision rejects publication; if a conflicting manual file appears later, discovery fails, while subscription list/update/remove and session status/stop remain available. A corrupt subscription is omitted with scoped diagnostics, can be removed, and cannot be overwritten by update. Validate a whole document before catalog merge, including finite JSON numbers and structural outbound contract.

The reserved command subscription can coexist with a profile of that name using explicit run. Composite uses the same logical names with no new backend. If a node disappears or changes endpoint, an old composite reference may no longer resolve; references are never rewritten.

### Legacy state and rollback

State v1 labeled identities have length 2, v2 length 4; unlabeled length 3 in both. Both versions are strictly validated for version-specific identity/outbound coherence, duplicate identities, ownership and structure. Effective identity is computed only after validation. Read-only list/completion/run/check do not rewrite v1; remove remains available. New add or successful update atomically publishes v2 under the existing lock, retaining slugs and canonical digest for unchanged outbounds. Failure preserves version and profiles (safe metadata may change). Upgrade alone does not count as outbound change or affect counters. Older builds cannot read v2; no automatic downgrade or credential backup.

Structural validation is separate from public-name policy. A structurally valid legacy subscription containing obvious sensitive names is excluded from discovery with only fixed reason and subscription name. Explicit list/update/remove remain available. A safe updated set restores discovery; a retained sensitive identity/slug rejects publication rather than silently renaming. Unsafe/corrupt JSON is not updateable. Ordinary URL components are not automatically treated as credentials.

## Runtime snapshots and security

One snapshot supplies the selected profile and direct composite dependencies, digest and compilation; managed digest is canonical outbound without timestamps, URL or display metadata. Shared manager refuses changed digest until the old session ends; use isolated separately if needed. New shared manager independently discovers and checks digest. Update/remove do not stop active VPNs. An isolated group check captures its managed catalog once, retaining bytes even for members not yet checked; update/remove are not cancellation. A new independent command discovers the current catalog. Manual files are captured at selection. Status/stop use session identity, and re-add does not bypass digest checks.

Both proxy runtimes share an allowlist and preserve TLS SNI/HTTP authority during pinning. Standalone root helper independently captures a caller-owned private file via nofollow dirfds, validates full runtime shape, endpoint and transport, creates a root-only copy used for native check/run. Composite captures validated config and sealed memfd. Arbitrary paths, external plugins, exec/dial overrides are forbidden; only the built-in Shadowsocks subset above is accepted. VLESS/VMess/Trojan stream endpoint network tcp, manual QUIC udp; normal Shadowsocks tcp/udp/both; plugin tcp. See [security](SECURITY.md).

Composite DNS capability depends on validated outbound.network, not endpoint_network: absent/[] means TCP+UDP; string/list tcp or udp restricts payload; both means both. Plain IPv4 DNS requires UDP, DoH TCP. Incompatible default or split assignment rejects in compilation and independent root validation; roles without upstreams have no such requirement. Use compatible explicit upstream, not automatic fallback. This is a necessary capability check, not proof of reachability or plain DNS TCP fallback. Standalone DNS is unchanged.

Credentials never serve as slug source. Compare known complete auth values against source label (or unlabeled hostname) and final slug: short values whole-name only, substring for lengths at least 8 including normalized forms. Labeled host is not used as slug base. Known auth values include transient skipped entries. URL is private; extra candidates are explicit auth query-key values and final path segment of length at least 12 containing more than ASCII letters alone. Ordinary URL components are not credentials. This bounded heuristic may conservatively reject names or miss arbitrary secrets; not a universal detector. Diagnostics expose fixed reasons, known protocols, indices/ranges and counts, not raw feed, identity tuples, URI, native stderr or credentials.

Standalone readiness requires live sing-box, expected TUN and native Box.Start completion event before optional probe. Schema/build/readiness are not handshake evidence. Native subscription/REALITY, shared/isolated and composite, egress/DNS/guard and failure/cleanup acceptance remain separate; see [native procedures](roadmap/NATIVE_ACCEPTANCE.md), [STATUS](roadmap/STATUS.md) and [acceptance matrix](../tests/ACCEPTANCE_MATRIX.md).
