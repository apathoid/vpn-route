# Архитектурные решения

Решения фиксируют концепцию и ограничения переносимой реализации, не являются доказательством native correctness.

| ID | Решение | Альтернатива и компромисс |
|---|---|---|
| D01 | Backend-first: vopono/native tools владеют собственными возможностями, vpn-route координирует | Новый VPN runtime избыточен; остаётся зависимость от совместимости native версий |
| D02 | Профиль независимо от имени провайдера; логические пути и backend kind | Hardcode `wrk`, имён сервисов или хостов исключён; duplicate profile names отвергаются |
| D03 | Shared по умолчанию, isolated по запросу; AF_UNIX attachments + idle timeout | Сессия на каждый запуск медленнее; постоянные tunnels требуют лишнего lifecycle. Активный профиль не hot-reload |
| D04 | Прямой TTY через namespace entry и privilege drop; daemon держит guardian | PTY relay ломает shell interaction; узкое `!use_pty` требует осознанной sudo policy |
| D05 | Immutable root helper, explicit user authorization, private profile files | Не выдавать произвольный root shell и не переносить credentials в store. NOPASSWD остаётся чувствительной привилегией; необходим audit |
| D06 | IPv4 pinned endpoints, per-namespace fail-closed routing, scoped host rules | Автоматический fallback direct недопустим; зависимость от host network/firewall и native backend сохраняется |
| D07 | Composite policy владеет routes/DNS, два независимых backend adapters | Не вкладывать два VPN daemons друг в друга; ограничения ровно два tunnels, один split CIDR set, нет автоматического failover |
| D08 | DNS suffix via local dnsmasq, DoH relay при явном выборе, NSS isolation по backend kind | Не дублировать dnsmasq и не скрывать host resolver глобально; приложение может использовать собственный DNS/IPC |
| D09 | Setup readiness отличается от reachability; optional probe, явный check, host ping | Не замедлять каждый attach обязательным внешним запросом; нельзя обещать handshake по ready marker |
| D10 | Nix flake + lock, opt-in module, explicit users/profileDir | Не hardcode UID и не навязывать host firewall. Package-only install не является полной настройкой |
| D11 | Импорт baseline без переписывания runtime; `src/`, `nix/`, `tests/`, `docs/`, `.agents/` по назначению | Не копировать JS/Node-архитектуру RO и не обобщать заранее; исторические одноразовые logs не часть спецификации |
| D12 | Evidence: regression, package build, native acceptance отдельно | Успех mocks не доказывает real namespace/kill switch. Проверки с root выполнять только в согласованной среде |

## C02 — implementation decisions

| ID | Решение | Альтернатива и компромисс |
|---|---|---|
| D13 | Подписка — источник обычных proxy profiles; только явная ручная синхронизация, один локальный converter | Не новый backend, не daemon/timer и не provider registry; auto-update отложено |
| D14 | Private XDG state per canonical profileDir, atomic last-known-good publication, per-subscription writer lock | Один JSON: единая точка публикации, no reader lock during fetch, no generation pointer/materialized cache/DB. Компиляторы требуют только stat/read_bytes/read_text, поэтому ProfileBytes дешевле generations |
| D15 | Точный label+protocol, unlabeled protocol+endpoint+port; duplicate identity rejected; deterministic ASCII slug/suffix, retained names preserved; reserve all previous slugs during update; operation-local ProfileBytes | Нет fuzzy matching, глобальной транзакции или перезапуска существующих туннелей |
| D16 | Недоверенный remote outbound проходит общий безопасный контракт и независимую проверку фактически потребляемых root bytes | Не доверять managed marker, не оставлять unsafe passthrough; Root-only canonical standalone snapshot + captured composite config / sealed memfd; explicit nested schema, VLESS/VMess/Trojan stream tcp / manual QUIC udp, SS tcp/udp/both; reject unsafe manual passthrough, no new sudo |

### Converter and dependency decision

D17 — ограниченный local Python stdlib converter (src/subscription_converter.py, initial commit 8241602a8e17e23fdddbdd9867cbbc64a43cd7dd, GPLv3 project license). Исследованные кандидаты: sub2singbox (MIT, source returns None on parse errors and verbose diagnostics may echo input), subscription-converter (redistribution license not established), sub-store-convert (broader JS workflow, external actions not excluded), sing-box-subscribe-cli / other Go converters (mapping completeness and safe invocation not established). Full proof of suitability for these candidates was not obtained; no third-party converter introduced. Local parser limits scope to four URI schemes and two envelope formats, rejects ambiguous/malformed supported inputs, skips known unsupported schemes with count; rejects unknown schemes, has no external I/O or native protocol implementation. Tradeoff: maintain mapping and golden fixtures, unsupported options fail rather than being silently lost.

D18 — existing curl with explicit immutable CA trust, same-origin HTTPS redirects, full fetch deadline 30s, 8 MiB cap; native check separately bounded 60s. No external conversion/endpoint DNS/probes. Actual locked Nix schema check with sing-box 1.14.4 and with_utls: PASS on b78b6833e6d4c570d3f97cc243acd7ff298c5ea5, CI run 47379481796. No change to nixpkgs lock. Native handshake and adversarial VM acceptance remain UNVERIFIED.

D19 — retain existing session key and digest algorithm for manual profiles; managed digest is canonical outbound bytes. Composite direct dependencies are captured from one discovery and compiled from the same bytes. Root-only copy is cleaned on normal exit; abnormal SIGKILL may leave root-only runtime files, no background cleanup added.

See [C02](roadmap/C02_PROXY_SUBSCRIPTION_MANAGEMENT.md), [SUBSCRIPTIONS](SUBSCRIPTIONS.md) and [STATUS](roadmap/STATUS.md).

## C02R — review remediation

| ID | Решение | Основание / компромисс |
|---|---|---|
| D20 | Exact upstream REALITY backport on locked sing-box 1.14.4; native >=1.14.5 | Известный fix 39501357a присутствует в v1.14.5 и последующих проверенных tags; сохраняем nixpkgs lock, без форка или компенсации TLS в vpn-route. Alternative 1.14.7 evaluation подтверждён, handshake нет. |
| D21 | В рамках update резервировать все предыдущие slugs; атомарно валидировать документ перед discovery merge | Нет исторического registry; unknown schemes/invalid states не превращаются в silent deletion; genuine manual conflict остаётся ошибкой. |
| D22 | Safe native options по общему контракту; TUN readiness до optional probe; fixed safe diagnostic reasons | Не возвращать произвольный passthrough или сырые логи; root-only snapshot остаётся с известным SIGKILL lifetime. |
| D23 | Native schema validation bounded batches (64 / 512 KiB) после individual structural checks | При 1000 профилей измерен 60s timeout per-profile check. Upstream check вызывает box.New, который конструирует все outbounds; проверка invalid non-final outbound подтверждает отказ. Runtime по-прежнему проверяет точный single-outbound config; нет cache/worker pool, discovery не оптимизируется без измеренной необходимости. |

## C02R.2 — final review remediation

| ID | Решение | Основание / компромисс |
|---|---|---|
| D24 | Separate v1 structural validation from public-name policy; short auth values only whole-name match; known long values substring; bounded URL token candidates | Ordinary URL path/query values are not automatically secrets. No migration/version bump/rename; sensitive legacy document omitted from catalog but explicit update/remove possible. No universal detection claim. |
| D25 | Existing process ownership propagates backend failure; terminal DROP before controlled teardown; no forced app termination | No new watchdog; manager uses guardian PID/start ticks and ready marker, checks before greeting; isolated status observes same identity. Upstream vopono 1.0.1 preserves namespace with unaccounted processes. Native crash/fail-closed proof still pending. |
| D26 | Standalone waits native Box.Start INFO event plus TUN and liveness | Upstream box.go logs only after all startup stages; private scanner discards native output, no fixed extra delay/remote probe. Composite startup uses available outer deadline. |
| D27 | Unified package minimum sing-box 1.14.4 with exact backport, >=1.14.5 native | Older schemas unverified; consciously apply to entire package rather than multiple dependency selections. Exact reverse dry-run handles an already-backported 1.14.4, no new options or lock updates. |

## C02R.3 — runtime lifecycle

| ID | Решение | Основание / компромисс |
|---|---|---|
| D28 | Revoke existing helper-ready; check both markers; privileged terminal DROP comment | No new registry/event protocol, no atomic admission claim. Marker operation after privilege drop; root entry uses guard, not caller marker. |
| D29 | Remove scoped forwarding before waits; explicit nonzero on DROP + WAN-down failure | Preserve original guard; best-effort cleanup continues after individual failures, no universal firewall recovery. Native proof pending. |
| D30 | Composite Box.Start private bounded stream reader per native process | No generic supervisor/logging framework. Sealed check/run config, same readiness predicate, no network probe. |
| D31 | Startup child ownership until valid greeting; cancel under existing lock; observed guardian teardown awaited | PID-checked handoff and owned socket identity. Slow native cleanup may delay return; avoid killing a helper during protective cleanup. No forced application restart/kill. Shared diagnostics inspect only original attachment after app exits. |

## R24 — REALITY extension compatibility

| ID | Решение | Основание / компромисс |
|---|---|---|
| D32 | Ignore REALITY `spx`, reject nonempty `pqv` | Supersedes the R04 rejection of both nonempty extensions. SpiderX is Xray fallback crawler behavior, not required for successful REALITY authentication; sing-box does not reproduce it. ML-DSA-65 verification requested by `pqv` must not be silently downgraded. No provider-specific behavior, native schema or runtime changes. |

## C02R.4 — mixed subscription/native plugin

| ID | Решение | Основание / компромисс |
|---|---|---|
| D33 | Explicit unsupported outcome, exact identity check before update | Keep prior strict fatal invalid/unknown/security/schema policy; skip only known validated capabilities, do not silently remove old identities, no persistent registry or merging. |
| D34 | Built-in v2ray-plugin WebSocket subset, shared pure parser in immutable contract | sing-box v1.14.4 [plugin.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/plugin.go) maps registered constructors, no exec; [args.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/args.go) accepts escaping/first duplicate; reject ambiguous syntax rather than emulate all SIP003. [v2ray.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/v2ray.go) uses websocket/path=/, HTTP Host=cloudfront.com, TLS server address if host absent, mux default 1, positive values wrap VMess mux destination; external [CLI](https://github.com/shadowsocks/v2ray-plugin/blob/master/docs/CLI.md) uses mux count, so >1 unsupported. TLS requires explicit host to preserve both authorities; cert/certRaw rejected. [WebSocket client](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/v2raywebsocket/client.go) dials pinned serverAddr with separate HTTP Host, [std TLS](https://github.com/SagerNet/sing-box/blob/v1.14.4/common/tls/std_client.go) verifies certificates by default. [obfs.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/obfs.go) default http, intentionally out of scope. |
| D35 | Plugin TCP-only native network and endpoint permissions | [SS outbound](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/shadowsocks/outbound.go) sends ordinary UDP directly through dialer, not plugin. [Router](https://github.com/SagerNet/sing-box/blob/v1.14.4/route/route.go) rejects unsupported network. Disable independent UDP path via explicit native network and strict guard metadata; no automatic UoT/mux or new transport. Native packet proof pending. |
| D36 | Fixed contextual diagnostics, transient aggregate reasons | Keep safe exception boundaries, entry indices not identity; batch schema range not exact attribution. No raw logs/URI or diagnostics registry. |

## C02R.5 — source-specific normalization and final diagnostics

| ID | Решение | Основание / компромисс |
|---|---|---|
| D37 | Exact duplicate WS path equivalence | VLESS/Trojan only for ws and exact equality after separate single URI/query decoding; no ambiguous fallback, no provider-specific behavior or native change. |
| D38 | SIP002 source defaults, strict manual/root | Original v2ray-plugin [main.go at 7d70ea7](https://github.com/shadowsocks/v2ray-plugin/blob/7d70ea7a51a79f91f53a490cca40556fa744ce90/main.go) defines host=cloudfront.com, websocket.Config Header Host=*host, TLS ServerName=*host. Native [v2ray.go v1.14.4](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/v2ray.go) falls back to serverAddr for TLS when host absent. Materialize default only in SIP002. [Native args.go](https://github.com/SagerNet/sing-box/blob/v1.14.4/transport/sip003/args.go) accepts one trailing separator; reject duplicates/escaping. Original fastOpen and disableAccessLog are presence flags, logConfig controls only logs (case-insensitive known levels; unknown rejected by local strict subset); classify these as unsupported rather than silently discard. Original password enters hysteria2.Config only; preserve transient auth check, reject in WebSocket mode. |
| D39 | Reject incompatible composite DNS assignment | Actual validated plugin outbound is TCP-only; endpoint network alone cannot infer UDP payload capability. Reuse DNS contract in compiler and root over captured configs; reject plaintext DNS for plugin role, no fallback or new forwarder. |
| D40 | Complete fixed reasons and transient skip context | Require reason in every _error invocation, preserve safe fallback; add skipped index/known credentials only for current operation, aggregate all-unsupported reasons. No new state or identity scheme. |

## C02R.6 — generalized DNS and runtime lifecycle remediation

| ID | Решение | Основание / компромисс |
|---|---|---|
| D41 | Generalize D39 using outbound.network | Pinned sing-box [NetworkList.UnmarshalJSON/Build](https://github.com/SagerNet/sing-box/blob/v1.14.4/option/types.go), [router](https://github.com/SagerNet/sing-box/blob/v1.14.4/route/route.go), and [VLESS](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/vless/outbound.go), [VMess](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/vmess/outbound.go), [Trojan](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/trojan/outbound.go), [SS](https://github.com/SagerNet/sing-box/blob/v1.14.4/protocol/shadowsocks/outbound.go): native network list is payload capability, empty default both; require UDP for plain DNS and TCP for DoH. No additional manifest metadata, framework or structural relaxation. |
| D42 | Stop acknowledgement terminates admission immediately | Break current selector batch on accepted stop; earlier attachments still cause refusal. Existing IPC/exit codes/cleanup unchanged. CLI acknowledges request, not completion; no wait protocol. |
| D43 | Register expected TUN before reader start and isolate reader cleanup failure | Keep reader registration before start (including asynchronous interruption); after process registration record validated interface before reader initialization. Catch reader RuntimeError locally, report fixed reason, continue remaining readers/interface cleanup and return nonzero. No universal lifecycle framework; critical cleanup order and bounded reader join unchanged. |

## C02R.7 — endpoint-aware profile identity

| ID | Решение | Основание / компромисс |
|---|---|---|
| D44 | Supersede D15: exact source label (if any), protocol, server and port | Real feed diagnostics reported 85 old collision groups, 348 entries, distinct endpoints in every group. No provider heuristics, DNS, auth/transport discriminators or deduplication. Endpoint replacement creates new identity; reserve old slugs during update, no tombstones. |
| D45 | State v2 with strict v1 read and lazy atomic upgrade | Old identities valid only with original version; derive effective identity after validation, compare retained entries by it. Successful sync writes v2; failure preserves old version/profiles. No automatic downgrade/backup or migration framework. |
| D46 | Shared identity and contextual safe collision diagnostics | Same identity for supported, parsed unsupported, validated stored profiles, counters and slug mapping. Check labels/slug against known auth material; no raw identity in errors. Keep existing deterministic hash suffix and strict duplicate rejection. |


D45 — C02R.8: reuse the captured invocation catalog, retain independent shared-manager digest checks, and distinguish check HTTP status from owned-runtime cleanup. Ordinary launcher status, shared idle lifetime, and critical teardown ordering are unchanged. Bash active job lookup and native jobspec signals replace polling completed job records; AWG absence is established only from a successful link inventory. No supervisor, cache, or additional dependency.
