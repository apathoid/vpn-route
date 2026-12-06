# Диагностика

### Диагностика VPN: команда `check`

```bash
vpn-route check wrk                          # HTTPS GET через VPN, отдельный временный namespace
vpn-route check wrk-split-proxy              # проверка полного маршрута composite
vpn-route check --shared wrk                 # проверить уже запущенный shared, либо создать его
vpn-route check --url https://example.com/ --timeout 15 wrk
vpn-route check --ping-server wrk            # ICMP к адресу Endpoint с хоста (без VPN)
vpn-route check --ping-server xeovo xeovo-uk # один вложенный sing-box профиль
vpn-route check xeovo                        # HTTPS: все профили из каталогов xeovo/ и вложенных
vpn-route check --ping-server xeovo          # ICMP: все серверы профилей группы xeovo
vpn-route check --group xeovo                # явно выбрать группу (даже если есть профиль xeovo)
vpn-route check xeovo europe                 # все профили под xeovo/europe/
vpn-route check --color=always xeovo          # ANSI-цвета даже при перенаправлении
vpn-route check --no-color xeovo              # всегда обычный текст (например, в лог)
vpn-route check --help
```

По умолчанию выполняется **полный HTTPS GET** к `https://example.com/` внутри
временного изолированного namespace. `curl` загружает ответ, но не выводит HTML:
вместо него показываются итоговый HTTP-код, длительность и IP удалённого узла.
Для isolated check требуются HTTP-ответ без ошибки (после не более трёх
перенаправлений) и успешное завершение принадлежащего команде runtime.
DNS, TLS, timeout, HTTP 4xx/5xx, недоступный туннель, ошибки `curl` и
ошибки cleanup возвращают ненулевой код завершения. Поддерживаются собственные HTTP/HTTPS URL,
в том числе внутренние корпоративные endpoints. Внешний запрос отправляется
выбранному сайту, а не на VPN-сервер. `--timeout` ограничен 1–60 секундами;
по умолчанию 10 секунд. Передача учётных данных прямо в URL запрещена.
`curl` запускается без использования HTTP-прокси из окружения (`--noproxy '*'`).

**Важно:** проверка HTTP демонстрирует достижимость *конкретного URL через
выбранную сетевую политику*, а не гарантирует, что каждый маршрут composite
использует нужный VPN. В split-профиле URL может идти через default-соединение;
для проверки корпоративного маршрута укажи URL ресурса из этого маршрута.

`--shared` использует (или создаёт) общий namespace и **на время запроса
считается настоящим приложением**: после окончания проверки запускается
обычный 30-секундный idle timer, если других приложений нет. Без `--shared`
временный namespace закрывается немедленно по завершении проверки; работающий
общий namespace не затрагивается.

`--ping-server` не запускает VPN. Он разрешает адрес(а) endpoint из
выбранного профиля и отправляет один ICMP echo к каждому **с хоста**; для
composite проверяются оба endpoint. Отсутствие ответа **не означает**
недоступность WireGuard, AmneziaWG или sing-box: сервер может запрещать ICMP.
Ответ на ping также **не подтверждает** UDP/TCP-доступность порта, VPN-handshake,
авторизацию или корректность DNS/маршрутизации внутри туннеля.

Для `proxy`-конфигураций (`vmess`, `vless`, `trojan`, `shadowsocks`) команда
`--ping-server` извлекает поле `server` и отправляет ICMP echo к разрешённому
IPv4. Это **не** TCP-подключение к `server_port` и **не** проверка авторизации
или TLS прокси. Надёжнее проверять HTTPS через обычный `vpn-route check`.

**Проверка групп.** Название группы соответствует пути к подкаталогу под
`wireguard/`, `amneziawg/`, `proxy/` или `routes/`, без имени каталога backend.
Например, файлы `proxy/xeovo/de.json` и `proxy/xeovo/europe/uk.json`
относятся к группе `xeovo`; команда `vpn-route check xeovo` проверит оба
профиля. Вложенные группы можно указать как `xeovo europe` или
`xeovo/europe`. Группа объединяет профили с одинаковым префиксом пути
независимо от backend. Все члены проверяются **последовательно**, в порядке
имён, с итогом `N/M passed`; ошибки отдельных профилей не прерывают остальные.
После каждой проверки выводится явный `PASS`/`FAIL` с именем профиля, а в конце
результаты дополнительно сгруппированы по состоянию — сначала `PASSED`, затем
`FAILED`, с кодом ошибки у неуспешных профилей:

```text
vpn-route: group xeovo: 3/4 passed, 1 failed
  PASSED (3):
    xeovo/de
    xeovo/fr
    xeovo/uk
  FAILED (1):
    xeovo/nl (exit 22)
```

В терминале успешные профили подсвечиваются **зелёным**, неуспешные —
**красным**. При перенаправлении вывода (или без TTY) ANSI-последовательности
не добавляются. `--color=always` принудительно включает цвета, `--no-color`
или `--color=never` отключают их; `NO_COLOR` и `CLICOLOR=0` также отключают
автоматическую подсветку. В одиночных проверках тоже выводится статус
`PASS`/`FAIL`; в режиме `--ping-server` цветом выделяется и ICMP-результат
каждого endpoint. Код завершения 0 возвращается только тогда, когда все
проверки успешны.

Если существуют одновременно профиль `xeovo` и каталог `xeovo/`, приоритет
остаётся за **отдельным профилем**. Используй `vpn-route check --group xeovo`,
чтобы принудительно выбрать каталог. Пустые и несуществующие группы не
принимаются; `--ping-server` и `--shared` нельзя сочетать, как и в одиночной
проверке. Обычная групповая HTTPS-проверка создаёт отдельный временный
namespace для каждого профиля. При `--shared` могут быть созданы отдельные
общие сессии для **каждого** профиля с обычным таймером простоя.

### Проверка shell

```bash
vpn-route run wrk zsh
# уже внутри:
tty
stty size
ps -o pid,ppid,pgid,sid,tpgid,stat,cmd -p $$
# проверь Tab, Backspace, Ctrl+C, вставку из буфера, resize, затем:
exit
```

`stty size` должен отражать реальные строки и столбцы; `PGID` и `TPGID` для shell должны совпадать при активном интерактивном вводе. Затем проверь, что правила исчезли после завершения:

```bash
sudo nft -a list chain inet filter forward | grep 'vpn-route:'
```

### Внешняя проверка готовности (необязательная)

```bash
VPN_ROUTE_PROBE_URL='https://1.1.1.1/cdn-cgi/trace' vpn-route run wrk zsh
```

По умолчанию проверяется только готовность root-helper и kill switch. Если нужна проверка WireGuard handshake или достижимости внутреннего ресурса до запуска приложения, можно задать конкретный доступный health URL через `VPN_ROUTE_PROBE_URL`.

## Различение причин сетевого сбоя

- `systemctl status vopono-daemon` / `journalctl -u vopono-daemon` — состояние daemon. Не перезапускайте его при активных приложениях без понимания последствий.
- `vpn-route check --ping-server PROFILE` — ICMP с хоста, не VPN handshake. `vpn-route check PROFILE` — прикладной HTTP(S) запрос через namespace.
- В isolated shell: `ip -4 route`, `ip -4 route get ADDRESS`, `getent ahostsv4 example.com`, `cat /etc/resolv.conf`, `curl -4 --noproxy '*' --max-time 10 https://1.1.1.1/cdn-cgi/trace` для отделения DNS от IP-доступности. Не отправляйте реальные ключи и полные конфиги в логи.
- Для composite проверьте отдельно реальный ресурс в split CIDR, внешний ресурс по default route и DNS suffix. Общий PASS не проверяет второй tunnel.
- При включении глобального VPN или смене NetworkManager профиля сравните host `ip -4 route get ENDPOINT`, `ip rule`, firewall, host-side veth forwarding до и после. Не удаляйте kill switch и не расширяйте firewall до allow-all для диагностики. Эта комбинация ещё не принята как поддержанная.
- Внешний HTTPS probe может быть недоступен даже при работающем VPN; выбирайте адрес согласно цели проверки. Для старого shared manager изменение профиля/окружения не является hot reload.

## Native acceptance

Используйте тестовые профили и отдельную машину/VM. По [матрице](../tests/ACCEPTANCE_MATRIX.md) подтвердите IPv4 routing, блокирование direct/неправильного tunnel, DNS и IPv6 leak checks, сброс capabilities, TTY, остановку и cleanup при ошибках. Записывайте версию vopono/nixpkgs/backend, команды, наблюдения, выходные коды и ограничения, удаляя секреты.

## Subscription diagnostics

`subscription list` показывает last success/attempt и safe result, не URL/credentials. Failed update сохраняет last known good; ошибка durability после публикации означает изменение могло уже произойти. Отдельно проверяйте `vpn-route check NAME/slug` или `--group NAME`; успешная синхронизация/schema check не подтверждают handshake. Для proxy/composite необработанные sing-box stderr и startup log tails не выводятся, чтобы исключить утечки credentials. [SUBSCRIPTIONS](SUBSCRIPTIONS.md).

## C02R: безопасные стадии диагностики

Ошибки fetch/conversion/state/schema validation различаются; startup передаёт только фиксированные сообщения root validation, TUN timeout/early exit и смены profile digest. Для shared startup читается ограниченный хвост только текущего запуска. `VPN_ROUTE_LOG_LEVEL` задаёт native log level, но standalone threshold не выше INFO, чтобы получать private Box.Start completion event; сырые логи не выводятся и не сохраняются сканером. Безопасного полного debug dump нет. `check --ping-server` проверяет host ICMP, `check` — connectivity внутри namespace; ready marker означает только локальную готовность после TUN/guard. Не выводить URL подписки, URI или необработанные native ошибки в отчёты.

## C02R.2

Standalone helper ждёт точную untagged INFO строку `sing-box started (...)` без ANSI colour (upstream Box.Start пишет её только после успешного s.start, включая Started/PostStart), наличие TUN и liveness процесса. Scanner оставляет только root-only marker и утилизирует остальные native строки. Это не удалённый handshake. 18s local standalone budget; composite имеет до 90s в существующем outer CLI deadline 105s, optional probe до 50s и не позже 95s с начала guardian; сложные долгие конфигурации всё ещё ограничены общим startup budget. При завершении helper guardian отзывает session-ready; manager перестаёт выдавать успешные greeting, isolated status перестаёт показывать сессию. Фиксированные ошибки composite имеют один префикс `vpn-route composite:` и проходят общий exact allowlist; `proxy endpoint resolution failed` не заменяется общей ошибкой profile. Сырые diagnostics не выводятся пользователю.

## C02R.3: runtime failures

Composite proxy теперь ждёт native Box.Start INFO event каждого sing-box (также с auto_route/auto_redirect false), ожидаемый TUN и liveness перед продолжением route/DNS setup. Root-owned sealed config включает INFO для event; exact check/run bytes сохранены. Bounded line scanner полностью потребляет поток и отбрасывает raw output после event; при teardown reader завершается вместе с backend. Startup limits 10/90/95/105/110s не увеличены. При failed shared startup CLI сообщает об отмене owned manager и ждёт cleanup под startup lock; это ожидание может выйти за 110s при медленном native teardown. При неуспешном закрытии egress предпочтение отдаётся safe причине namespace egress closure unconfirmed. Shared app получает общее сообщение о disconnect после окончания foreground command; мгновенного уведомления и автоматического restart нет. Изоляция TTY/exit code не меняется. Никаких новых внешних probe.

## C02R.4: subscription conversion

Fatal conversion: `entry N (protocol): invalid: fixed reason`, N — порядковый номер непустой записи, protocol только известное имя или unknown. Причины различают payload/size, URI/endpoint/UUID/TLS/REALITY, transport/plugin validation и unknown parameters; неожиданные исключения дают общую безопасную причину. Native structural failure содержит index, batch schema rejection/timeout — диапазон entries (не утверждение о точном виновнике). Successful sync сохраняет added/updated/unchanged/removed/unsupported и агрегирует skip reasons по protocol/reason. При failed update сообщается сохранение предыдущих профилей, если они существовали; durability errors отдельно. Не выводятся raw URI, credentials, plugin_opts, unknown key names, native stderr, traceback. Не добавлен persistent diagnostic history.

## C02R.5: specific reasons and unsupported outcomes

Примеры fixed reasons: invalid URI authority, unexpected URI path for transport, WebSocket query path is required, conflicting WebSocket paths, invalid percent encoding, invalid text field, unsupported VLESS encryption/flow/packet encoding, invalid TLS server name/ALPN, invalid VMess JSON structure/encoding, invalid Shadowsocks userinfo. Не печатать raw input/label/exception. All-unsupported failure включает Skipped entries summary; empty payload — отдельная причина. Unsupported identity transition/ambiguity содержит entry N (known protocol) и skip reason; last known good сохраняется по прежнему контракту. Native batch range — границы группы, включая возможные пропуски, не точная атрибуция. Composite DNS: Composite DNS policy requires UDP but the selected proxy supports TCP only; use a DoH upstream for this VPN role. Сообщение фиксировано и разрешено в safe startup diagnostics.

## C02R.6: DNS payload и stop/reader diagnostics

Plain DNS через TCP-only outbound: `Composite DNS policy requires UDP but the selected proxy supports TCP only; use a DoH upstream for this VPN role`. DoH через UDP-only outbound: `Composite DNS policy requires TCP but the selected proxy supports UDP only; select a compatible DNS upstream`. Обе fixed reasons разрешены для shared startup diagnostics с compiler/root префиксами. Успешный stop выводит `vpn-route: shared tunnel stop requested for PROFILE`, подтверждая только принятие запроса, exit code прежний. Ошибки reader start/join: `backend output reader startup failed` / `backend output cleanup incomplete`; cleanup продолжает обработку остальных ресурсов, итоговая failure `runtime cleanup incomplete`. Raw thread exception/backend output не выводятся.

## C02R.7: identity collisions

`entries 17 and 42 (vless): Duplicate proxy entry (same identity)` — same identity and outbound. `Ambiguous duplicate node identity (same identity)` — differing outbound at same identity. Parsed supported/skipped or skipped/skipped conflict reports both original entry indices, protocol and fixed skip reason. Previously supported → unsupported retains single current entry index. Stored metadata mismatch: Invalid stored proxy identity; duplicates: Duplicate stored proxy identity. No raw identity tuples, host/port, labels or credentials. Multiple distinct endpoints sharing a label are no longer an error.

## C02R.8: Check timing and outcome

An isolated HTTP check now succeeds only when the HTTP application and its owned runtime complete successfully. A successful HTTP response followed by guardian cleanup failure prints a separate fixed cleanup diagnostic and returns nonzero. An ordinary `run` still returns the application status. A shared check observes its own attachment after the request; an observed disconnect fails the check, but no shared manager is stopped or awaited for teardown. Group checks continue sequentially and report aggregate failure.

Set `VPN_ROUTE_DEBUG_TIMING=1` for opt-in monotonic elapsed seconds on stderr. Independent stages: `profile/discovery` (once in the invoking command), `profile/capture` (selected profile and direct dependencies), `prepare/resolve` (local configuration preparation and DNS), `namespace/firewall/startup` (from prepared configuration to readiness), `shared/admission` (including cold manager startup or warm attachment), `application` (foreground entry and command), and `teardown` (guardian stop and wait, not temporary-directory removal). A cold shared manager may log its own startup timings separately; shared admission already includes that wait. `total` is the enclosing check duration including group processing and unmeasured overhead. Only reached stages are emitted; ICMP has no tunnel stages. Timing does not enable probes, change exit status or log configuration/credentials.

For standalone tunnels, opt-in `teardown/forwarding`, `teardown/backend` and (AWG only) `teardown/interface` are sub-durations of the guardian teardown, not additive to its total. The privileged helper measures using Linux's monotonic boot-time clock (`/proc/uptime`, centisecond resolution) and writes fixed numeric lines into the existing private log. The CLI accepts only those fixed stage names and numeric values; never raw native logs. The explicit internal `--timing` flag affects diagnostics only; composite's distinct lifecycle is unchanged. Shared manager teardown timings remain in its private log if it was started with timing enabled.

## C02R.9: Diagnostic robustness

A nonzero application or namespace-entry status during `check` reports `connectivity check failed; see diagnostics above` without assuming curl actually ran. Runtime and cleanup failure diagnostics and exit codes remain separate. Diagnostic log readers open with nonblocking/no-follow flags, accept only regular files verified by descriptor, and read at most 16 KiB from the tail, respecting the existing startup offset. Unsupported objects and filesystem read failures are ignored; the existing filtered reasons and timing allowlists are unchanged. WG/AWG retain their existing startup log-tail display (up to 6000 decoded characters per log, within the 16 KiB read bound). This prevents the FIFO-open hang, not arbitrary filesystem latency. An isolated group check retains its captured managed configurations after subscription update/remove; removal is not cancellation. See [SUBSCRIPTIONS](SUBSCRIPTIONS.md).
