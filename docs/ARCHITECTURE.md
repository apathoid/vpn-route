# Architecture and ownership

## Components

```mermaid
flowchart TD
  CLI[CLI: profile, argv] --> MODE{shared / isolated}
  MODE -->|shared| M[User manager / AF_UNIX]
  MODE -->|isolated| V[vopono exec]
  M --> V
  V --> G[session.sh: guardian]
  G --> H[privileged.sh: root helper]
  H --> W[WG / AWG / sing-box / nftables]
  H --> C[composite_privileged.py]
  C --> D[dnsmasq / DoH relay]
  CLI --> E[privileged --enter]
  E --> P[ip netns exec / setpriv]
  P --> A[envexec / app with original TTY]
```

The user command does not pass through daemon PTY; guardian retains the environment and CLI launches the application separately. vopono owns namespace/veth creation/deletion and standalone WG creation. For AWG, proxy and composite, vopono creates a base namespace without VPN/its kill switch; helper installs its own policy before application admission. Native components are part of the contract, not interchangeable stubs.

| Path | Responsibility |
|---|---|
| src/cli.py | CLI, catalog, standalone compilation, AF_UNIX manager, launch, diagnostics |
| src/composite.py | Two-profile policy compilation, CIDR normalization, AllowedIPs, manifest |
| src/composite_dns_contract.py | Common DNS transport contract and normalization |
| src/proxy_composite_contract.py | Bounded sing-box outbound/TUN contract, shared plugin validation |
| src/subscription_converter.py | Local URI conversion and exact source identity |
| src/subscription_http.py | Bounded private HTTPS fetch |
| src/subscription_state.py | Private versioned atomic subscription state and locking |
| src/subscriptions.py | Manual synchronization, validation, stable names, discovery/CLI |
| src/session.sh | Unprivileged guardian, readiness, FIFO, owner PID |
| src/privileged.sh | Privileged entry/setup/gc validation, IPv4 guard, host forwarding, AWG/proxy lifecycle |
| src/composite_privileged.py | Independent root-side manifest validation, tunnel/route/firewall/DNS setup and cleanup |
| src/composite_doh_forwarder.py | Dropped UID/GID, loopback UDP/TCP, HTTPS wire format with TLS hostname validation |
| src/envexec.py | Read user environment after privilege drop and exec argv |
| nix/ | Immutable dependencies/scripts, authorization and daemon; not credentials |
| tests/, completions/ | Regression and shell interfaces |

The imported baseline was not semantically refactored. Do not introduce abstraction hierarchies merely because CLI is large; split only on concrete need, preserve manager protocol unless explicitly changed.

## Profile sources and snapshots

The manual source is the private external profile directory. Managed proxy profiles come from a single atomic private XDG JSON per subscription. Per-subscription writer flock serializes fetch/parse/check/publish/remove; readers see whole snapshots without waiting for HTTP. Explicit sync only; no scheduler. Conversion produces supported entries and transient skipped context (protocol/reason/index/identity/known auth); recognized unsupported branches alone may skip, invalid/unknown/unsafe fail. All-unsupported and retained-to-unsupported fail atomically. No full parser for wholly unsupported schemes. Common immutable validation owns normalized plugin options; URI-specific defaults belong to converter only.

Exact labeled identity is label/protocol/source host/port, unlabeled protocol/host/port; retained slug survives credential/transport rotation, endpoint change is remove+add. The same node_identity/effective_identity contract drives converter, state validation, counters, names and parsed unsupported transitions. v1 is read without mutation after validation; successful add/update publishes v2 under same lock; failure metadata preserves original version/identities. No DNS, cache, migration machinery or new runtime registry.

The manual catalog keeps an observed regular filename's logical identity even if its bounded read/classification fails or it disappears after enumeration. A `None` kind represents an unavailable catalog entry only; it participates in collision/selection/completion and is rejected before any backend or endpoint resolution. Fixed-format directories do not undergo eager full configuration validation. At selection, read bounded regular nonsymlink bytes and confirm the WG/AWG classification against that snapshot when applicable; a changed classification fails closed. Composite dependencies must also have confirmed kinds. At selection, capture profile and direct composite dependencies from one catalog and use the exact bytes for digest and compilation; managed canonical outbound excludes metadata. Manual file captured at selection. A group check retains the invoking catalog's managed bytes even after update/remove, including later members. New independent command discovers current catalog; a new shared manager independently discovers and checks expected kind and digest before startup. Warm and cold admission also verify both in the greeting. No persistent cache. Runtime endpoint DNS resolves on host to IPv4 and pins private temporary configuration; source not rewritten.

Standalone privileged validation consumes an independently captured root-only copy, composite uses captured validated runtime config in sealed memfd; root does not trust user compilation or metadata. See [subscriptions](SUBSCRIPTIONS.md) and [security](SECURITY.md).

## Session ownership and admission

Shared key is canonical profileDir plus logical name; digest guards repeat admission. Unprivileged manager owns tunnel session and listening AF_UNIX socket. Application owns attachment; EOF releases it. Status/control/incomplete handshake are not attachments. Final attachment starts 30-second default idle timeout. Stop refuses while active; accepted stop immediately ends selector batch/admission, including pending and immediate attach paths. Earlier accepted attach still refuses stop. Acknowledgement is not completed teardown.

Shared CLI owns its newly created Popen until valid greeting from same PID (SO_PEERCRED) and expected kind and digest. Check cancellation can interrupt lock/greeting waits before handoff; only ownership transfer and cleanup are protected. Existing per-profile flock is held until handoff or cancelled manager exit. SIGINT/SIGTERM during startup cancels owned child, unwinding existing contexts. Greeting within attempt wins deadline race. Reused manager is not cancelled. Socket cleanup checks identity, never just timeout. When guardian opened FIFO, stop can be sent before readiness; wait for its teardown through vopono, including reader closure after revocation. Bounded pre-guardian fallback remains for unobserved guardian; native cleanup can extend return past startup budget. No watchdog.

Isolated session is per run, registered after readiness using PID/start ticks/namespace and readiness markers for status, not authorization. Complete private registry files publish atomically without overwriting an existing entry; cleanup owns the temporary inode from creation through publication and verifies identity before removal. A cancellation between publication and application entry cannot strand its own registration. CLI releases guardian after command. GC captures tagged host forwarding rule handles before reading namespace inventory and removes only captured handles of the caller UID for absent names; inventory or unconfirmed deletion failure is explicit. It does not expand candidates by tag after the inventory. Stable-chain identity and native reload remain distinct obligations. Check evaluates owned isolated guardian cleanup after context exits; ordinary run preserves application status. Shared check observes attachment after request but does not own manager teardown.

Root independently verifies inputs and ownership. Privileged entry validates guard policy DROP and absence of privileged terminal DROP comment vpn-route:teardown; then ip netns exec and setpriv drop UID/GID/groups and bounding/inheritable/ambient capabilities and enable no_new_privs before reading user environment/exec. Admission is not atomic with application launch; independent guard protects separately.

## Readiness, failure and cleanup

Guardian receives mandatory local helper readiness, optional health probe only after that, holds helper through FIFO and monitors helper process. Proxy readiness requires native Box.Start completion event, expected TUN and live process (for each composite proxy too); not remote handshake. Composite checks proxy/AWG/DNS/DoH before ready and in existing lifecycle loop. Unexpected backend exit causes standalone helper failure.

Controlled helper cleanup revokes caller-owned helper-ready after privilege drop before backend waits. Guardian checks marker/process, revokes session-ready, closes owner FIFO and waits helper. Manager checks guardian PID/start ticks and both markers in existing loop, before greeting and after select; when failure detected refuses greeting, releases socket/session. Isolated status checks same identity/markers. If marker removal fails, successful terminal guard still refuses privileged entry; stale unprivileged discovery possible until exit is detected. Foreground applications are not killed or migrated; preserve TTY/signals/exit status. Shared disconnect is reported after foreground return without replacing status. New explicit session is independent.

Controlled teardown retains guard, attempts terminal DROP (fallback verified WAN veth down), removes scoped host forwarding before backend waits, continues best-effort cleanup of owned resources. Unconfirmed egress closure and cleanup failures are reported; hard SIGKILL, simultaneous failures, daemon/firewall reload and actual native teardown remain unverified. See [security](SECURITY.md). No new supervisor, watchdog or service.

## Composite policy

Composite policy is sole owner of routes and DNS. Two adapters provide validated metadata; neither creates independent routing policy. DNS suffix path, upstream IP routes and firewall guard agree with selected tunnel. Common DNS normalize_policy validates actual captured proxy outbound.network for assigned default/split upstreams: absent/[] is TCP+UDP; plain IPv4 DNS requires UDP, DoH TCP. Endpoint transport metadata is not payload capability; no extra manifest flags, new forwarder or fallback. Compiler uses compiled config; root uses independently captured/validated bytes before effects. Built-in SS plugin uses strict common pure normalization and TCP-only network/endpoint authority; source defaults never passed to root parser as extensions.

Native proxy validation remains batched for subscription schema, exact config for runtime. Sealed composite config, private bounded stream readers and expected TUN registration preserve independent check/use binding. Reader startup/join failures continue remaining cleanup with safe diagnostics. No duplicate native routing or DNS engines.

## Check presentation and last results

The existing sequential check owns profile selection, capture and execution. Rich display consumes bounded immutable progress snapshots; it neither schedules probes nor owns the VPN runtime. Unprivileged check state stores only the latest observation per canonical scope, logical profile and check type; a short atomic reset establishes ownership and conditional per-result commits release the database before the next probe. List reads current discovery and compares the captured digest and kind against the saved observation, without starting a tunnel. SQLite schema v2 changes only the completed-row constraint to allow NULL kind for a failed observation with NULL digest; existing v1 reads remain read-only and the first write migrates atomically with reset ownership intact. Ordinary run does not depend on presentation or check storage.

## Change policy

First establish whether native mechanism exists; change vpn-route only for concrete responsibility. Compare native backend with vpn-route when diagnosing regressions. Current documents define public behavior; native acceptance establishes actual boundaries (see [matrix](../tests/ACCEPTANCE_MATRIX.md)). Historical C02 and remediation decisions are in [history](roadmap/HISTORY.md).
