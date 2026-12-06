# Безопасность и границы

**Внимание:** приложение управляет privileged сетевым состоянием. Данная версия перенесена из рабочего архива, а не прошла полноценный security audit. До использования на доверенной машине необходима native проверка. Не выдавайте NOPASSWD helper недоверенным локальным пользователям; имя namespace и принадлежность UID не являются полноценной защитой от злонамеренного авторизованного пользователя. Не позиционируйте network namespace как sandbox приложений или контейнер с изоляцией файлов/IPC.

## Привилегии

- NixOS-модуль разрешает `sudo -n` только на конкретный immutable `vpn-route-privileged`. `!use_pty` ограничен этой командой для сохранения controlling TTY. Не выдавать NOPASSWD для `ip`, `nsenter`, `bash`, `setpriv`, Python или произвольного backend binary. Не отключать `use_pty` глобально.
- Helper проверяет SUDO_UID/GID, template namespace `vo_vr******-uUID`, host vs namespace, user-owned файлы/директории и наличие guard при входе; затем `ip netns exec` и `setpriv` сбрасывают uid/gid/groups, bounding/inheritable/ambient capabilities и включают `no_new_privs` до чтения environment/exec приложения.
- Root-side composite manifest validation независима от unprivileged compiler. Не расширять поддерживаемую форму конфигов через неограниченный passthrough root. AWG и composite отвергают shell hooks/произвольные параметры, в отличие от standalone WG, который передаёт pinned wg config vopono: безопасность его интерпретации зависит от vopono, поэтому использовать только доверенные конфиги. Standalone и composite proxy используют общий структурный контракт с независимым root-side check/use binding. Это ограничение входа, не полноценный adversarial audit.
- В native review проверить file ownership/path/TOCTOU, symlink, uid/capability, environment, subprocess argv, root config parsing и права на runtime directory. Не утверждать отсутствие escalation только на основании unit-тестов.

## Routing и DNS

- Host `inet filter forward` должен существовать; исходная среда использовала `policy drop`. Helper не создаёт/не перестраивает глобальную политику. Добавляются узкие tagged forward правила к pinned endpoint IP/port и обратному трафику. GC удаляет только свои правила для отсутствующего namespace соответствующего UID; не flush ruleset.
- Namespace guard устанавливается до допуска приложения, допускает loopback, выбранный tunnel и закреплённые transport endpoints. Composite не допускает fallback split route через default tunnel. Реальные backend, nftables hook ordering, conntrack, reload и IPv6 требуют проверки на целевой машине.
- Endpoint DNS lookup происходит на хосте до запуска (не скрывается от host resolver). NSS isolation одиночных профилей opt-in (только nscd), composite по умолчанию маскирует также systemd-resolved sockets и сохраняет локальный resolver через bind при необходимости. Отключение composite NSS или application-level DoH может обходить split DNS. Host IPC/proxy sockets и уже запущенные GUI-процессы могут обходить network namespace. Не обещать абсолютную защиту от утечек.
- Composite DoH не выполняет host DNS bootstrap и не возвращается к plaintext при TLS/HTTP failure. Bootstrap IPv4 направляется через выбранный tunnel, проверяется hostname сертификата; plaintext и DoH не смешиваются в одном suffix group. Relay запускается с uid/gid 65534 и без supplementary groups.

## Secrets и эксплуатация

Хранить реальные `.conf`/`.json` вне проекта и `/nix/store`, с ограниченным доступом (0600/0700). Не импортировать их через Nix path literal, `builtins.readFile` или `environment.etc.*.source`. Временные файлы/логи и diagnostics могут раскрывать endpoint, DNS и другие параметры; приватные логи не публиковать. В репозитории только synthetic fixtures и placeholders.

`ready` означает готовность локального setup (или успешный optional probe), но не доказанный VPN handshake и не полную проверку маршрутов. Native приёмка: trusted test VM, проверить host firewall неизменность, tunnel loss, root helper termination, daemon/firewall reload, IPv6 и DNS утечки. См. [матрицу](../tests/ACCEPTANCE_MATRIX.md) и [STATUS](roadmap/STATUS.md).

## C02: недоверенные подписки и proxy configuration

Секреты остаются в приватном XDG state; URL передаётся curl через stdin, не argv. Только TLS с CA trust, same-origin redirects, bounded response. Общий allowlist outbound применяется к manual и managed, включая nested TLS/transport/multiplex/udp_over_tcp. Standalone root helper проверяет полный runtime shape, endpoint и допустимый network из bounded regular file, создаёт root-only private copy; check/run используют её. Composite захватывает proxy config до сетевых эффектов, запускает с sealed memfd. Это не доказательство native adversarial security; A14/A27/A30 требуют согласованной VM. Существующие WG/AWG пути не проходили расширенный audit. [SUBSCRIPTIONS](SUBSCRIPTIONS.md).

## C02R: lifecycle и секреты

Standalone root-only snapshot создаётся с приватными permissions, используется и для check, и для run; EXIT/INT/TERM очищают его. SIGKILL может оставить root-only credentials в `/run/vpn-route-proxy.*` до reboot. Не добавлен GC/daemon. Readiness marker всех standalone backend создаётся после privilege drop, так что подмена пользовательского пути не даёт root write. Для proxy перед marker проверяются TUN и liveness процесса. Прежние WG/AWG check/use paths остаются в scope отдельного A14 audit. Логические имена проверяются по ограниченной политике известных auth values и отдельных URL token candidates; обычные URL components не считаются секретами. См. SUBSCRIPTIONS. Никаких raw backend log tails в proxy/composite CLI.

## C02R.2: failure lifecycle

При контролируемом teardown helper сначала вставляет terminal DROP в существующую namespace guard output chain (fallback — опустить проверенный WAN veth), затем завершает backend и удаляет scoped host forwarding rules. Guard не удаляется. Если приложения продолжают держать namespace, они не должны получать direct fallback; vopono 1.0.1 `ManagedNamespaceGuard::perform_teardown` сохраняет namespace при unaccounted processes и не освобождает его veth/masquerade на этой ветке. Приложения не убиваются и не переводятся в новый namespace. При SIGKILL helper cleanup не исполняется: остаётся ранее установленный независимый guard и возможны остаточные pinned endpoint exceptions / root-only файлы; фактическое состояние и cleanup требуют native acceptance. Не утверждать отсутствие egress после crash на основании rootless fixtures. Полный WG/AWG privileged audit остаётся A14.

## C02R.3: defensive cleanup

Readiness revocation выполняется без root authority над пользовательским path. Guard сохраняется; после отзыва readiness helper пытается установить terminal DROP, при ошибке отключает проверенный WAN veth. При отказе обоих действий выводится фиксированное namespace egress closure unconfirmed, результат helper/guardian nonzero. Во всех ветках scoped host FORWARD exceptions удаляются best effort до ожидания backend; отказ одного handle не должен пропустить остальные. Далее backend и принадлежащие runtime ресурсы освобождаются best effort; guard не удаляется. Ошибки marker, forwarding, process/interface cleanup не означают подтверждённое закрытие egress; повторные INT/TERM не прерывают controlled cleanup. При ошибке marker и успешном terminal DROP root entry отклоняется независимо от marker. Если обе защиты не сработали, исходный guard остаётся, но безопасность фактического egress не утверждается. Native SIGKILL, simultaneous failures, stale vopono resources и actual firewall/packet tests остаются UNVERIFIED. stop control reply подтверждает принятие stop, не завершение cleanup; application exit code остаётся независимым.

## C02R.4: native SIP003 subset

Разрешены только top-level plugin/plugin_opts в Shadowsocks с встроенным v2ray-plugin. Common parser принимает bounded ASCII option keys, ограниченный набор значений и отклоняет backslash escaping, embedded equals, control characters, duplicates и неизвестные keys. Privileged validator независимо проверяет тот же subset; произвольные plugin types и nested plugin fields не проходят. Внешние executable, server mode, file/certificate overrides, TLS bypass, bind/endpoint overrides запрещены. Native v1.14.4 v2ray-plugin использует pinned dialer/serverAddr, отдельную HTTP authority и стандартную TLS verification; TLS без host отклонён из-за несовместимых defaults. Native SS UDP dial обходит plugin: network=tcp и endpoint transport tcp обязательны, uot/multiplex combinations запрещены; исходные guards не ослаблены. Rootless contract и native schema не доказывают actual packet isolation, native egress A14/A27/A30 остаётся pending. Diagnostics только fixed reason/index/protocol и aggregated counts; никакого raw input/exception/native stderr.

## C02R.5: source-specific compatibility without privileged expansion

SIP002 source default host не применяется к manual/root native JSON; common parser принимает один unambiguous trailing separator, но запрещает ambiguous escaping, unknown keys, external plugin, server mode, file/certificate/dial/bind overrides. Source-only unsupported options никогда не передаются в native config; extra Hysteria2 transport password используется только как transient известное auth value при public-name validation, не попадает в state или diagnostics. Composite DNS capability выводится из independently captured/validated plugin config, не доверяется endpoint metadata и не ослабляет guard. Plain DNS incompatible role rejects before network effects. Native DNS/egress acceptance остаётся отдельно.

## C02R.6: DNS и partial initialization

Root DNS compatibility проверяется до network effects по уже захваченным и независимо валидированным proxy configs; не доверяет endpoint metadata или capability flags. TCP-only outbound + plain DNS и UDP-only outbound + DoH отвергаются, без автоматического fallback. Composite proxy process и его validated ожидаемый TUN регистрируются до reader initialization; reader регистрируется до start. RuntimeError при start получает fixed diagnostic; RuntimeError при join или незавершившийся reader фиксирует cleanup failure, но не пропускает оставшиеся readers/interfaces. Порядок readiness revocation, egress closure, scoped forwarding removal, backend termination, readers и interface cleanup сохранён. Никаких новых прав или глобальных таймаутов; native egress/cleanup verification отдельно.

## C02R.7: managed identity and public names

Both state versions are independently structurally validated; version-specific labeled length and exact outbound protocol/server/port coherence, no repair of malformed state. Effective identity is computed only on validated stored entries. Label extraction covers both labeled shapes; original label or unlabeled hostname and final slug checked against all known credentials including transient skipped values. Labeled host is not used as public slug base. Identity collision diagnostics use entry indices and fixed protocol/reason only, never raw label/endpoint/config/credentials. Atomic publication and private file permissions unchanged; no automatic backups or downgrade.

## C02R.8: Scoped cleanup

Standalone backend termination selects active (running or stopped) Bash jobs and signals the associated jobspec, retaining the existing 30 × 100 ms grace and wait. Completed job records do not trigger extra waits. AWG deletion is idempotent only when a successful link inventory confirms the expected interface is absent; query errors and surviving interfaces remain failures. No changes to readiness withdrawal, egress guard, forwarding revocation, sudo policy, or cleanup ownership. Native network and adversarial process-race verification remain separate.

The optional internal `--timing` argument is accepted only at the existing standalone helper entry after exact arity/flag validation. It does not authorize anything or affect validation, forwarding, readiness or teardown. No caller environment is trusted by root, no sudo rule or dependency changed; only fixed timing lines are emitted to the existing log and allowlisted by the unprivileged CLI.
