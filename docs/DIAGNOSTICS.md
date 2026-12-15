# Diagnostics

## VPN connectivity: check

```bash
vpn-route check wrk
vpn-route check wrk-split-proxy
vpn-route check --shared wrk
vpn-route check --url https://example.com/ --timeout 15 wrk
vpn-route check --ping-server wrk
vpn-route check --ping-server provider uk
vpn-route check provider
vpn-route check --ping-server provider
vpn-route check --group provider
vpn-route check provider europe
vpn-route check --color=always provider
vpn-route check --no-color provider
vpn-route check --help
```

By default perform a full HTTPS GET to https://example.com/ in a temporary isolated namespace. curl reads the response but suppresses its body; reports final HTTP status, elapsed time and remote IP. Success requires successful HTTP response (up to three redirects) and successful teardown of the owned runtime. DNS, TLS, timeout, HTTP 4xx/5xx, inaccessible tunnel, curl and cleanup errors return nonzero. Custom HTTP/HTTPS URLs including internal resources are allowed; no embedded credentials. Timeout 1–60 seconds, default 10. curl bypasses environment proxies (--noproxy '*'). This is a request to the selected site, not to the VPN server.

HTTP success demonstrates reachability of one URL under selected policy, not correctness of every route. In composite profile choose a URL inside split CIDR to test that route and a different URL for default. --shared uses/creates a shared namespace and counts as a real attachment during request; after final attachment default 30-second idle timer applies. Isolated checks tear down their own namespace immediately, not unrelated shared ones.

--ping-server resolves source endpoint(s) and sends one host ICMP echo to each (both for composite), with no VPN. Proxy uses server IPv4, not server_port. ICMP failure may be server policy; success does not prove TCP/UDP port, authorization, TLS, handshake, DNS or routing inside tunnel. HTTP through actual VPN is stronger evidence of application reachability.

## Groups and output

Repeatable `--target PATH` selects a union of profiles/groups without changing positional path parsing. See [CLI](CLI.md#check) for ordering, deduplication and validation. Multiple explicit targets execute sequentially in first-selection order, deduplicate overlaps, aggregate failures and omit the single-selector persisted-results hint and retain full logical profile names.

Group name is common logical prefix under wireguard/, amneziawg/, proxy/ or routes/, including managed subscription prefix. Groups combine backends and arbitrary nested paths. Slash and space forms equivalent. Exact profile wins on collision unless --group; empty/nonexistent groups rejected. --ping-server cannot combine with --url or --shared. Ordinary HTTPS group check creates an isolated namespace per profile; shared mode may create a shared session per profile.

Members run sequentially in name order. Expected failure of an individual profile, including unavailable discovery/classification, malformed composite routing defaults or invalid proxy dependency JSON/shape, does not interrupt later members. Input recursion failures are localized at parsing/copying; no blanket runtime exception suppression. Invalid composite configuration fails before native tunnel launch, with the captured fingerprint retained where available. A recognized but unavailable name is retained; no backend is guessed and no network probe starts for it. A completed failure without a confirmed kind is persisted with NULL kind/digest; it is not evidence of a particular transport. Interactive check defaults to a Rich dashboard. Running, completed and interrupted share the progress, compact left-aligned counters, bounded outcome previews and persistence footer. Completion retains the last ten Passed and Failed in execution order, with accurate hidden counts and neutral empty markers; the waiting preview is removed. Cancellation keeps the same outcomes and shows Unchecked, including the cancelled active member. Elapsed freezes when the check ends. Previews consume only the current execution snapshot, not SQLite, and also work with --no-save, save errors and supersession. A safe persisted-results hint uses `vpn-route list -P GROUP` (add `p` for ICMP and `g` for forced group selection); it is omitted when results were not saved or were superseded. Non-TTY, --verbose or timing mode uses compact plain output; --output plain/dashboard/auto selects presentation, with fallback when the terminal is unsuitable. Plain has one line per completed profile and a final summary. Failed rows include a known safe reason or the actual exit code (which need not originate from curl); an optional final hint points to --verbose. The default VPN presentation has no redundant connectivity heading; ICMP is explicitly marked `ICMP` in the check/list/summary header. This is a presentation label only, not a change to the meaning of ICMP or VPN observations. Monochrome/ASCII bars distinguish states by character. --color=always forces colors; --no-color/--color=never disables, NO_COLOR and CLICOLOR=0 disable automatic colors. No cursor control in plain. Dashboard preview names abbreviate the middle of long logical paths, preserving the final component or distinguishing suffix where width permits; ASCII uses three dots. Full profile names, list, TSV, saved results and counts are not abbreviated. Grouped list headers pair the full path and statistics when they fit, otherwise wrap. Human-readable interactive check/list output is left-aligned with one top blank row, normally two cells of padding on either side and a maximum external width of 160 cells; the existing Rich layout adapts on resize, reducing padding/preview rows when necessary. TTY geometry is independent of Live capability: TERM=dumb keeps padding and the 160-cell cap but uses plain output, with the existing warning for an explicit dashboard request. Each Live frame uses one current geometry snapshot. CheckDisplay's own safe warnings wrap inside the same geometry; native child diagnostics are not reformatted. Counter width depends on the maximum count, not terminal width. Redirected plain, TSV, completion and native diagnostics/application output are not padded or constrained. When a final Live frame cannot preserve the essential counters and persistence outcome, restore the cursor and print a complete plain summary. Verbose preserves technical context with safe diagnostics.

Results are stored in a private SQLite database under XDG_STATE_HOME (default ~/.local/state), scoped by canonical profile directory. VPN and host ICMP have separate last-result rows. A validated check resets its selected keys atomically, then commits each finalized result before the next probe. Latest committed reset owns overlapping keys; a superseded commit is reported separately. Ctrl+C/SIGTERM cancels remaining checks (130/143), preserves committed rows and does not record cancellation as a network failure. Shared lock and warm greeting waits are interruptible. An owned cold manager or isolated guardian completes scoped cleanup before return; other shared attachments are not stopped. --no-save bypasses the result database entirely. Initialization failure aborts before probing; save failures are reported separately and may make an otherwise successful command nonzero.

List reads saved observations offline. A changed or unconfirmed captured configuration is STALE; verbose explains changed kind/digest, inaccessible current configuration or unavailable original fingerprint. Invalid persisted semantic fields are unavailable rather than trusted; hot-journal recovery belongs to SQLite on a subsequent writer, not a read-only list. Missing results are unchecked; unavailable configuration is distinct from unavailable storage. A saved observation whose source cannot be classified/captured remains STALE, including an unclassified failure; verbose shows the previous outcome and safe reason. Version 1 check-result databases are readable without migration; a writer atomically upgrades to version 2 (same columns, permits NULL kind only for FAIL without digest). Existing results/reset tokens are preserved; older binaries that support only v1 cannot read or write a migrated v2 check database. No reverse migration is provided. A successful old result does not establish current connectivity. Managed catalog captured once per invocation; updates/removal do not replace captured bytes or cancel group checks, even for later profiles. See [subscriptions](SUBSCRIPTIONS.md).

## Terminal and readiness checks

```bash
vpn-route run wrk zsh
# Inside the namespace:
tty
stty size
ps -o pid,ppid,pgid,sid,tpgid,stat,cmd -p $$
# Check Tab, Backspace, Ctrl+C, paste, resize:
exit
```

stty size should reflect actual terminal dimensions; shell PGID and TPGID should match for foreground interactive input. After session teardown (shared idle may delay), inspect scoped host rules in an approved test environment:
```bash
sudo nft -a list chain inet filter forward | grep 'vpn-route:'
```
Do not assume other sessions' tagged rules should disappear.

Default readiness is local helper and guard setup, not remote peer response. Proxy additionally needs the exact native untagged INFO `sing-box started (...)` Box.Start completion event without ANSI, expected TUN and live process. Upstream emits after successful s.start including Started/PostStart. Standalone private scanner retains only root-owned marker, discards raw output; composite uses bounded line reader per proxy, drains after event and joins on teardown. Composite also waits for each proxy before route/DNS setup even when auto_route/auto_redirect false. The root-owned sealed config enables INFO, exact check/run bytes unchanged.

Optional gate for new tunnel creation:
```bash
VPN_ROUTE_PROBE_URL='https://1.1.1.1/cdn-cgi/trace' vpn-route run wrk zsh
```
Choose controlled URL appropriate to test, including internal route. Probe is connectivity not a direct assertion of handshake. Warm shared attachment does not probe. Local standalone proxy budget 18 s, composite up to 90 s inside outer CLI deadline 105 s, optional probe up to 50 s and no later than 95 s from guardian start. Other existing startup limits include 10 s and shared startup 110 s. Complex native configuration can exceed budget; failed owned manager startup waits for observed guardian cleanup under lock and can exceed 110 s. No extra watchdog/probe.

## Distinguishing network failures

- systemctl status vopono-daemon and journalctl -u vopono-daemon show daemon state; do not restart with active apps without understanding effects.
- Host ICMP differs from transport availability and remote handshake; check is an application request through the selected namespace.
- In an isolated shell: ip -4 route, ip -4 route get ADDRESS, getent ahostsv4 example.com, cat /etc/resolv.conf and curl -4 --noproxy '*' --max-time 10 https://1.1.1.1/cdn-cgi/trace distinguish routes, DNS and IP reachability. Never publish keys/full configs.
- Composite requires separate actual split CIDR, default-route and DNS suffix checks. Overall PASS does not prove both tunnels. For split DNS, verify the actual application's resolver use (not only a shell lookup); keep composite NSS isolation enabled and disable application-level DoH where needed. For GUI applications, verify that the process doing network I/O is in the intended namespace rather than an existing instance reached via IPC.
- Compare host ip -4 route get ENDPOINT, ip rule, firewall and host-side veth forwarding before/after global VPN or NetworkManager change. This coexistence is not accepted; never disable guard or broadly allow firewall for troubleshooting.
- An external probe can fail even with a working tunnel; use URL matching test goal. Existing manager does not hot-reload profile/environment.

## Safe runtime diagnostics

Fetch/conversion/state/schema failure and root validation/TUN timeout/early exit/digest mismatch are separate stages. Shared startup reads bounded tail of current attempt only. VPN_ROUTE_LOG_LEVEL configures native verbosity; standalone threshold is no higher than INFO to observe private Box.Start event. Proxy/composite raw native logs are not exposed; there is no safe full debug dump. Composite fixed messages use one vpn-route composite: prefix and exact allowlist; proxy endpoint resolution failed is not replaced by generic profile error.

On helper/backend failure guardian withdraws readiness, manager stops successful greetings and isolated status stops reporting active. On failed owned shared startup CLI reports cancellation and awaits cleanup. Shared disconnect is reported after foreground command returns, no immediate notification/automatic restart or app status replacement. Prioritize fixed namespace egress closure unconfirmed when both protective operations fail; do not claim guard closure without evidence.

Plain DNS with TCP-only proxy: `Composite DNS policy requires UDP but the selected proxy supports TCP only; use a DoH upstream for this VPN role`. DoH with UDP-only proxy: `Composite DNS policy requires TCP but the selected proxy supports UDP only; select a compatible DNS upstream`. Both allowed for compiler/root shared startup diagnostics. Accepted stop prints `vpn-route: shared tunnel stop requested for PROFILE`, not teardown confirmation. Reader failure reasons `backend output reader startup failed` / `backend output cleanup incomplete`; continue remaining cleanup, aggregate failure `runtime cleanup incomplete`. No raw thread exception/backend output.

## Subscription diagnostics

Subscription list reports safe last success/attempt and result, never URL/credentials. Failed update preserves last known good; durability failure after publication/unlink means change may already have occurred. Use check NAME/slug or --group NAME for separate connectivity. Successful sync/schema is not handshake.

Fatal conversion format: `entry N (protocol): invalid: fixed reason` with 1-based nonempty entry index and known protocol or unknown. Reasons distinguish payload/size, URI authority/path/percent/text, endpoint/UUID, TLS/REALITY, transport/plugin and unknown parameter errors; unexpected exceptions get safe generic fallback. Examples: unexpected URI path for transport, WebSocket query path is required, conflicting WebSocket paths, invalid percent encoding, unsupported VLESS encryption/flow/packet encoding, invalid TLS server name/ALPN, invalid VMess JSON structure/encoding, invalid Shadowsocks userinfo. Never raw URI/input, label/unknown key, credentials, plugin_opts, native stderr, traceback. Structural failure has index, batch schema rejection/timeout has entry range including possible skipped entries, not exact attribution.

Sync reports added/updated/unchanged/removed/unsupported and aggregate protocol/reason skips. All-unsupported failure includes Skipped entries summary; empty input is distinct. Retained identity becoming unsupported or ambiguous supported/skipped/duplicate skipped entries fails atomically with original entry indices, known protocol and fixed skip reason. Exact duplicate examples: `entries 17 and 42 (vless): Duplicate proxy entry (same identity)`; different outbound at same identity: `Ambiguous duplicate node identity (same identity)`. Stored mismatch: Invalid stored proxy identity; duplicates: Duplicate stored proxy identity. Distinct endpoints sharing label are valid. No raw identity tuples/host/port or persistent diagnostic registry. See [subscriptions](SUBSCRIPTIONS.md).

## Timing and check outcome

An isolated HTTP check succeeds only when the HTTP application and its owned runtime complete successfully. A successful HTTP response followed by guardian cleanup failure prints a separate fixed cleanup diagnostic and returns nonzero. An ordinary `run` still returns the application status. A shared check observes its own attachment after the request; an observed disconnect fails the check, but no shared manager is stopped or awaited for teardown. Group checks continue sequentially and report aggregate failure.

Set `VPN_ROUTE_DEBUG_TIMING=1` for opt-in monotonic elapsed seconds on stderr. Independent stages: `profile/discovery` (once in the invoking command), `profile/capture` (selected profile and direct dependencies), `prepare/resolve` (local configuration preparation and DNS), `namespace/firewall/startup` (from prepared configuration to readiness), `shared/admission` (including cold manager startup or warm attachment), `application` (foreground entry and command), and `teardown` (guardian stop and wait, not temporary-directory removal). A cold shared manager may log its own startup timings separately; shared admission already includes that wait. `total` is the enclosing check duration including group processing and unmeasured overhead. Only reached stages are emitted; ICMP has no tunnel stages. Timing does not enable probes, change exit status or log configuration/credentials.

For standalone tunnels, opt-in `teardown/forwarding`, `teardown/backend` and (AWG only) `teardown/interface` are sub-durations of the guardian teardown, not additive to its total. The privileged helper measures using Linux's monotonic boot-time clock (`/proc/uptime`, centisecond resolution) and writes fixed numeric lines into the existing private log. The CLI accepts only those fixed stage names and numeric values; never raw native logs. The explicit internal `--timing` flag affects diagnostics only; composite's distinct lifecycle is unchanged. Shared manager teardown timings remain in its private log if it was started with timing enabled.

## Bounded diagnostic readers

A nonzero application or namespace-entry status during verbose `check` reports `connectivity check failed; see diagnostics above` without assuming curl actually ran. Compact output retains actual status or a safe reason. Runtime and cleanup failure diagnostics and exit codes remain separate. Fixed critical cleanup notices are retained across owned bounded log tails, including during cancellation; no arbitrary proxy/composite log replay. Diagnostic log readers open with nonblocking/no-follow flags, accept only regular files verified by descriptor, and read at most 16 KiB from the tail, respecting the existing startup offset. Unsupported objects and filesystem read failures are ignored; the existing filtered reasons and timing allowlists are unchanged. WG/AWG retain their existing startup log-tail display in verbose/timing mode (compact check uses fixed safe reasons) (up to 6000 decoded characters per log, within the 16 KiB read bound). This prevents the FIFO-open hang, not arbitrary filesystem latency. An isolated group check retains its captured managed configurations after subscription update/remove; removal is not cancellation. See [SUBSCRIPTIONS](SUBSCRIPTIONS.md).

## Native acceptance

Use separate authorized test VM/host and test credentials. Confirm actual IPv4 routing, no direct/wrong-tunnel fallback, DNS/IPv6 leak tests, UID/capabilities, terminal, controlled failures and scoped cleanup. Record revision, vopono/nixpkgs/backend versions, commands, observed outcomes/exits, cleanup and limits without secrets. See [native procedures](roadmap/NATIVE_ACCEPTANCE.md), [matrix](../tests/ACCEPTANCE_MATRIX.md) and [STATUS](roadmap/STATUS.md).
