# CLI and lifecycle

## Run

```bash
vpn-route list
vpn-route run wrk zsh
vpn-route run wrk -- firefox-wrk
vpn-route run --isolated wrk -- curl https://ifconfig.me
vpn-route run example-uk -- firefox --no-remote
vpn-route run vless-eu -- curl --noproxy '*' https://1.1.1.1/cdn-cgi/trace
vpn-route status
vpn-route check wrk
vpn-route stop wrk
vpn-route gc
```

Profile paths use slash or separate components; see [configuration](CONFIGURATION.md). Explicit run is required for a profile colliding with a reserved command such as subscription. Run accepts --shared (default), --isolated, --nss-isolate and --no-nss-isolate. Options precede the profile path; everything after the final path component and optional -- passes unchanged to the application. Legacy --tty and --no-tty are accepted but have no effect: input and controlling TTY are always inherited directly. An interactive shell needs an interactive originating terminal.

## Status

```bash
vpn-route status
vpn-route status --shared
vpn-route status --isolated
vpn-route status --help
```

Status shows all active sessions of this profile directory, shared and isolated; each isolated session has its own row even for the same profile. Columns: PROFILE, MODE, PROTOCOL, NAMESPACE, ENDPOINT. Proxy protocol is vmess/vless/trojan/shadowsocks; WG and AWG show wireguard/amneziawg. Shared sessions are discovered through live Unix sockets. Isolated sessions register after readiness in private $XDG_RUNTIME_DIR/vpn-route/isolated/ and unregister after command completion. Status checks PID, start time, named namespace and readiness, removes stale registry records but does not change networking. No sudo, DNS or VPN startup. It does not show unrelated namespaces. After abnormal termination, gc may remove owned tagged host rules for missing namespaces; status does not do so.

## Shared and isolated sessions

Shared runs of the same profile and user use one namespace while the user manager retains it; applications can communicate via localhost inside that namespace. Different users/profiles remain separate. Isolated creates a separate namespace and owns cleanup on exit.

The unprivileged manager starts on first run; each CLI owns an open AF_UNIX attachment while the application executes. The final attachment closing starts the default 30-second idle timer; EOF on CLI crash releases the attachment. Status/control and incomplete handshakes do not count as applications or reset idle. Set VPN_ROUTE_SHARED_IDLE_SECONDS when first starting the manager (0–86400; e.g. 90). Stop rejects while applications are attached. A successful stop prints `vpn-route: shared tunnel stop requested for PROFILE`, acknowledging admission closure, not completed teardown; no later attachment is accepted by that manager, including in the same selector batch. Earlier accepted attachments still cause stop refusal.

After NixOS upgrade a live manager retains its previous implementation/protocol; close its applications and wait for removal or stop an idle manager before starting a new one. Warm attach does not repeat endpoint DNS, backend start, handshake, nftables setup or probe. The application enters the namespace after privilege drop. Changed digest is refused, not hot-reloaded; wait for removal or run isolated. Subscription update/remove does not stop existing sessions; status/stop use session identity even if profile disappeared. Shared disconnect detected after foreground command is reported without replacing its exit status or restarting/killing the application.

Cold readiness means local root-helper/guard setup; proxy additionally needs native start event, TUN and live process. No mandatory external HTTPS by default, no remote-handshake guarantee. To request a connectivity gate on new tunnel creation use VPN_ROUTE_PROBE_URL=https://example.com/. It is not rerun on warm attach. Use VPN_ROUTE_DEBUG_TIMING=1 for stage durations; manager logs are private under $XDG_RUNTIME_DIR/vpn-route/. See [diagnostics](DIAGNOSTICS.md). Ordinary run preserves application status independently of cleanup diagnostics.

## NSS isolation

Standalone WG/AWG/proxy defaults to no application NSS overlay. Use --nss-isolate to hide host nscd sockets (/run/nscd and /var/run/nscd) without masking the system resolver. Composite defaults to NSS isolation by backend kind, also masking systemd-resolved sockets and preserving local resolver as required for split DNS. --no-nss-isolate permits possible host DNS/NSS bypass; avoid for composite split DNS. Applications using their own DNS, including DoH, can bypass DNS suffix selection even with NSS isolation enabled. Disable application-level DoH when split DNS is required and verify actual resolver use. The flag affects only the launched application, not the tunnel or shared namespace. Names never determine the default.

## Help and completion

```bash
vpn-route --help
vpn-route help run
vpn-route run --help
vpn-route list --help
vpn-route status --help
vpn-route check --help
vpn-route stop --help
vpn-route gc --help
vpn-route subscription --help
```

Help does not start VPNs. Completion installed with package:
- Bash: $out/share/bash-completion/completions/vpn-route
- Zsh: $out/share/zsh/site-functions/_vpn-route

Open a new shell after system switch. Enable normal completion mechanisms (programs.bash.completion.enable for NixOS Bash, programs.zsh.enableCompletion or compinit for Zsh). Module links /share/bash-completion and /share/zsh into the system profile.

```bash
ls /run/current-system/sw/share/bash-completion/completions/vpn-route
ls /run/current-system/sw/share/zsh/site-functions/_vpn-route
```

```text
vpn-route <TAB>
vpn-route run --<TAB>
vpn-route run wr<TAB>
vpn-route run provider <TAB>
vpn-route run provider europe <TAB>
vpn-route stop provider <TAB>
vpn-route stop wr<TAB>
vpn-route check --<TAB>
vpn-route check provider<TAB>
vpn-route run wrk -- fir<TAB>
vpn-route run wrk -- ./scr<TAB>
```

Discovery is dynamic at arbitrary depth under wireguard/, amneziawg/, proxy/ and routes/ and includes local managed profiles. No rebuild for new files/directories. The hidden read-only vpn-route __complete interface does not create namespaces, require sudo or perform DNS. After executable selection use ordinary file completion rather than forcing child argument handling.

## Short options

Short and long aliases have identical semantics; existing long forms remain supported.

| Long | Short | Commands |
|---|---|---|
| `--help` | `-h` | all applicable |
| `--group` | `-g` | check, list |
| `--verbose` | `-v` | check, list |
| `--output` | `-o` | check, list |
| `--color` | `-c` | check, list |
| `--no-color` | `-C` | check, list |
| `--ping-server` | `-p` | check, list |
| `--summary` | `-S` | list |
| `--passed` | `-P` | list |
| `--failed` | `-F` | list |
| `--unchecked` | `-U` | list |
| `--stale` | `-T` | list |
| `--url` | `-u` | check |
| `--timeout` | `-t` | check |
| `--shared` | `-s` | check, run, status |
| `--isolated` | `-i` | run, status |
| `--no-save` | `-N` | check |
| `--nss-isolate` | `-n` | run |
| `--no-nss-isolate` | `-I` | run |
| `--all` | `-a` | subscription update |
| `--url-stdin` | `-U` | subscription add |
| `--user-agent` | `-A` | subscription add |

```bash
vpn-route list -S
vpn-route list -Fv
vpn-route list -gP xeovo
vpn-route check -t5 xeovo
vpn-route check -pN xeovo
vpn-route check -sv wrk
vpn-route run -i wrk -- firefox -P personal
vpn-route -i wrk firefox -P personal
vpn-route subscription update -a
```

Check/list use native argparse boolean clusters and attached/separate option values. Incompatible options remain errors. Run supports individual short options only before the logical profile; everything after the profile (and optional `--`) belongs to the application. Legacy `--tty` and `--no-tty` have no short aliases. Completion uses both spellings and respects value-taking options and application boundaries.

## Check

By default check performs a complete HTTP(S) GET via a new temporary isolated tunnel. --shared checks through an existing/new shared attachment. --ping-server instead sends host ICMP to endpoint(s), without VPN. --url, --timeout (1–60 seconds; default 10), --group, --color=auto/always/never and --no-color control checking. Host ICMP cannot be combined with --url or --shared, including unambiguous argparse abbreviations. Explicit URL presence is taken from the parsed option; even an explicitly supplied default URL is custom, and an empty value is invalid. Exact profile wins over group unless --group. Group checks sequentially continue after failures; aggregate zero only if all pass. Isolated check owns runtime teardown and fails on cleanup failure; shared check observes its attachment without owning teardown. Managed group catalog is captured once; concurrent subscription changes do not replace captured bytes or cancel the check. See [diagnostics](DIAGNOSTICS.md) for precise exit, color and reporting semantics.

A positional path remains a single target: `check provider uk` and `check provider/uk` are equivalent. To select independent paths, use repeatable explicit targets:

```bash
vpn-route check --target provider/uk --target wrk
vpn-route check --target provider --target other/nested
vpn-route check --group --target provider --target other
```

Each `--target PATH` (or `--target=PATH`) resolves an exact profile first, otherwise a recursive group. `--group` forces every requested path to be a group. Do not mix positional and explicit paths. All paths must resolve before reset or runtime effects; duplicates and overlapping groups check each logical profile once, in first-selection order (members retain catalog order). Multiple explicit selections use aggregate exit semantics and omit the single-selector saved-results hint. Completion offers full paths after a separate or attached `--target` and permits repetition. The historical `--t` timeout abbreviation remains accepted. Execution remains sequential; this does not enable C05 parallelism.

## List and saved check results

```bash
vpn-route list
vpn-route list --group provider --passed
vpn-route list --failed --summary
vpn-route list --ping-server --stale --verbose
vpn-route list --output tsv
vpn-route check --no-save --output plain provider
```

Check supports --output auto/dashboard/plain, --verbose (plain diagnostics) and --no-save (no result database access). Results are last observations, not live health or runtime admission policy. Interactive list defaults to a grouped table; redirected list defaults to the legacy name/type TSV unless summary or verbose is requested. Explicit --output table/plain/tsv, --group, mutually exclusive --passed/--failed/--unchecked/--stale, --summary, --verbose, --ping-server and color controls are supported. TSV is incompatible with summary/verbose. Table uses the grouped Rich presentation; interactive plain also wraps within the bounded terminal container, while redirected plain remains unpadded and untruncated. ICMP output is explicitly marked `ICMP` without redundant VPN headings; verbose explains computed STALE causes. See [diagnostics](DIAGNOSTICS.md) for dashboard composition and interactive geometry. For readable/classifiable profiles legacy TSV is unchanged (logical name, tab, backend kind). A discovered file whose classification or availability cannot be confirmed retains its logical name and uses `unavailable` as the second TSV field; this is a catalog status, not a backend. Group selection and completion retain such names; direct run/check cannot launch them. Verbose list explains unavailable configuration separately from the last check or an unavailable result store. Long group paths are never shortened in list/summary. Grouped table headers show the full group path and statistics on one row when both fit; otherwise they wrap without losing either. TTY geometry applies also with TERM=dumb (plain fallback rather than Live). List is offline; exact selection wins unless --group. See [diagnostics](DIAGNOSTICS.md) for state and outcomes.

## Subscriptions

`subscription add NAME [--url-stdin] [--user-agent UA]`, `subscription list`, `subscription update NAME`, `subscription update --all`, `subscription remove NAME`. Hidden URL prompt or explicit stdin. No network activity for list/completion/remove; managed names are ordinary list/run/check inputs. See [subscriptions](SUBSCRIPTIONS.md).
