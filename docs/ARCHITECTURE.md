# Архитектура и владение

## Компоненты

```mermaid
flowchart TD
  CLI[CLI: профиль, argv] --> MODE{shared / isolated}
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

Пользовательская команда не проходит через daemon PTY; guardian удерживает сетевую среду, а CLI запускает приложение отдельно. `vopono` владеет созданием и удалением namespace/veth, а в одиночном WG-пути также созданием WG. Для AWG, proxy и composite vopono создаёт базовый namespace без VPN и без своего killswitch; helper устанавливает собственную политику до допуска приложения. Поддерживаемые native компоненты — часть контракта, а не взаимозаменяемые заглушки.

| Путь | Ответственность |
|---|---|
| `src/cli.py` | CLI, профили, компиляция одиночных профилей, менеджер AF_UNIX, запуск, диагностика |
| `src/composite.py` | Декларативная компиляция двух tunnel profiles, нормализация CIDR, AllowedIPs, manifest |
| `src/composite_dns_contract.py` | Общий DNS transport contract и нормализация policy |
| `src/proxy_composite_contract.py` | Ограниченный sing-box outbound/TUN контракт |
| `src/session.sh` | Unprivileged guardian, readiness, FIFO, контроль PID владельца |
| `src/privileged.sh` | Валидация privileged entry/setup/gc, IPv4 guard, host forward, AWG/proxy lifecycle |
| `src/composite_privileged.py` | Независимая root-side валидация manifest, tunnel/route/firewall/DNS setup и teardown |
| `src/composite_doh_forwarder.py` | Пониженный UID/GID, loopback UDP/TCP, HTTPS wire format с TLS hostname check |
| `src/envexec.py` | Чтение пользовательского environment snapshot после сброса привилегий, exec argv |
| `nix/` | Immutable scripts и зависимости, авторизация, daemon service; не источник credentials |
| `tests/`, `completions/` | Регрессии и интерфейсы оболочек |

Код baseline перенесён без семантического рефакторинга. Не следует создавать иерархию абстракций по одному лишь размеру CLI. Разделять ответственность при появлении конкретной потребности; не ломать совместимость протокола менеджера без явного решения.

## Состояние и lifecycle

- Источник профиля — приватный каталог пользователя. При запуске hostname endpoint разрешается на хосте в IPv4 и pin-ится в временной конфигурации; исходник не переписывается. Рабочие файлы приватны; не добавлять в Nix store.
- Shared key зависит от канонического каталога профилей и логического имени; digest используется при проверке повторного присоединения. Менеджер пользователя держит tunnel session и listening AF_UNIX socket. Приложение владеет открытым attachment; EOF освобождает его. Status/control и незавершённый handshake не являются attachment. Последний attachment запускает idle timeout (30 s по умолчанию); stop отказывает при активных приложениях.
- Isolated session создаётся на каждый run; запись PID/starttime/namespace используется status, а не как авторизация. После команды CLI освобождает guardian. GC чистит только tagged host firewall rules вызывающего UID, когда namespace уже нет.
- Guardian получает обязательную локальную readiness от helper, затем выполняет optional health probe (если задан) и держит root helper через FIFO. При остановке/сбое освобождает его; реальные последствия SIGKILL, reload firewall и daemon crash требуют native acceptance.
- Root-helper независимо проверяет ввод на privileged boundary, не доверяет только компилятору. Привилегированное окружение не читает пользовательский environment для запуска приложения до `setpriv` с обычным UID/GID/группами, без capabilities и с `no_new_privs`.
- Composite policy является источником истины для маршрутов. Два tunnel adapters дают нормализованную metadata; ни один не должен устанавливать свою независимую routing policy. DNS suffix path, upstream IP routes и firewall guard должны согласовываться с выбранным tunnel.

## Направление изменений

Сначала установить, существует ли нативный механизм backend. Изменять vpn-route только при конкретной обязанности. Не подменять контракт vopono или sing-box неподтверждёнными предположениями; сравнивать прямой backend и vpn-route при поиске регрессии. Документы определяют публичное поведение, а native acceptance проверяет фактические границы (см. [SECURITY](SECURITY.md)).

## C02: источники профилей и snapshot

Manual discovery объединяется с локальными managed outbounds из приватного XDG state. Один атомарный JSON на подписку, writer flock, читатели без ожидания HTTP. Subscription CLI выполняет fetch/convert/schema validation только по явной команде. Снимок выбранного профиля и прямых composite dependencies передаётся существующим компиляторам и используется для digest; manager подтверждает digest в greeting. VPN lifecycle остаётся в прежних компонентах. Root standalone принимает проверенную root-only копию, composite использует захваченный runtime config через sealed memfd. [SUBSCRIPTIONS](SUBSCRIPTIONS.md).

## C02R.2: завершение backend и admission

Standalone proxy/AWG helper возвращает ошибку при неожиданном выходе дочернего backend. Composite проверяет proxy/AWG/DNS/DoH до публикации ready и в существующем цикле. Guardian проверяет sudo/helper после readiness, удаляет session-ready при выходе, закрывает FIFO и завершает свою сессию. Shared manager проверяет PID/start ticks guardian и marker в собственном event loop, непосредственно перед greeting и после select; при обнаруженном отказе перестаёт принимать attachments, закрывает socket и освобождает свою session. Isolated registry содержит тот же guardian identity/marker; status не выдаёт отказавшую сессию за активную. Foreground app сохраняет TTY/signals/exit code, уже запущенные приложения не убиваются и не переподключаются автоматически. Новая явно запрошенная сессия создаёт независимый namespace. Controlled teardown сохраняет guard и закрывает egress перед удалением forwarding; hard kill и native teardown остаются UNVERIFIED. Никаких новых watchdog/services.

## C02R.3: readiness revocation and startup ownership

Helper отзывает caller-owned helper-ready после privilege drop в начале контролируемого cleanup, до ожидания backend. Guardian проверяет marker и helper process, отзывает session-ready и закрывает owner FIFO; ждёт завершения helper. Manager и isolated status проверяют оба readiness marker и guardian identity. При обнаруженном отказе greeting не отправляется; privileged --enter дополнительно требует policy DROP и отсутствие привилегированного terminal DROP с comment vpn-route:teardown. Проверка не атомарна с запуском приложения; guard остаётся независимым от admission. Старые приложения не убиваются и не мигрируют. При ошибке удаления marker root-side terminal guard по-прежнему запрещает entry (если DROP установлен), но unprivileged discovery может видеть старую readiness до обнаружения завершения helper.

Shared CLI владеет созданным Popen до успешного greeting от того же PID (SO_PEERCRED) и совпавшего digest. Existing per-profile flock удерживается до handoff либо завершения отменённого manager; SIGINT/SIGTERM в startup передают отмену этому child, который unwinds существующие context managers. На успешном handoff greeting, полученный в пределах текущей попытки, выигрывает race deadline. Reuse уже существующего manager не отменяется. Socket удаляется только при совпадении identity и не по одному timeout greeting. Если guardian уже открыл FIFO, stop отправляется и до readiness; CLI ждёт helper teardown через vopono, в том числе когда reader уже закрылся после revocation. Прежний bounded pre-guardian fallback остаётся, если guardian не обнаружен. Native операции могут задержать возврат при cleanup; не вводится watchdog. Shared attachment после foreground app проверяется без блокирования, сообщает disconnect, не меняет exit code.

## C02R.4: conversion outcomes и native Shadowsocks plugin

Converter возвращает прежние entries/count и при синхронизации заполняет transient skipped context (фиксированные protocol/reason, exact identity и разобранный base outbound для проверки credentials). UnsupportedEntry создаётся только явно проверенными capability branches; остальные ошибки fatal. Policy update выполняется до публикации и не позволяет молча потерять старую identity вследствие skip; state version/lock/atomic writer остаются прежними. Известные полностью неподдерживаемые протоколы disjoint от хранимых типов, полноценный parser для них не создаётся. Native validation сохраняет batch sizes/deadline. Plugin normalization/validation — одна pure function в существующем common contract, который уже входит в immutable package и root helper. Independent root validation проверяет plugin context и TCP-only native network/metadata; pin сохраняет явную authority, guard/host exceptions используют существующий network contract. Standalone immutable copy/composite sealed memfd и lifecycle не изменяются.

## C02R.5: source normalization и composite DNS compatibility

URI format normalization принадлежит converter, не native transport: duplicate WebSocket path разрешён только при равенстве query path; SIP002 TLS host default материализуется из source semantics, manual/root parser не включает source-only режим. Common DNS normalize_policy проверяет назначения plaintext DNS upstreams по фактическому валидированному compiled Shadowsocks plugin outbound, а не endpoint_network. Compiler использует локально скомпилированный outbound, privileged helper — уже независимо захваченный и проверенный config; та же функция до network effects. Несовместимая policy отклоняется, DoH сохраняется; нет capability metadata в manifest, нового forwarder или fallback. Transient skipped context дополнен индексом и известными дополнительными credentials для public-name checks; storage/identity/atomic writer без изменений.

## C02R.6: DNS payload compatibility и stop admission

Обобщение D39: compiler и root используют прежний общий DNS contract и фактический валидированный native outbound. Отсутствующий network или пустой список — native default TCP+UDP; строка/список tcp/udp ограничивает payload. Plain IPv4 DNS требует UDP, DoH — TCP; несовместимое назначение default/split role отклоняется. Endpoint network из manifest описывает внешний транспорт и не участвует в этой проверке. WG/AWG, standalone DNS, native routing/forwarder и manifest shape неизменны. Успешный stop control прекращает обработку текущего selector batch немедленно; новый attach в той же manager instance после acknowledgement не допускается. Attach, обработанный раньше stop, сохраняет действующий отказ остановки. Socket cleanup и startup locking прежние; acknowledgement не означает окончание teardown.

## C02R.7: endpoint-aware managed identity

D15 replaced by D44: source label (if present), protocol, source server and port form exact identity. Retained profiles keep slug through credential/transport rotation and legacy upgrade, endpoint replacement is remove+add. Converter node_identity is reused by state validation/effective_identity and synchronization; v1 remains readable without mutation, v2 is published only on successful add/update under existing lock. Failure metadata preserves original version/identities. Same effective identity used for names, counters and parsed unsupported transitions. No DNS resolution, runtime changes, new registry or migration machinery. Canonical outbound bytes/digest and composite snapshot binding unchanged.

## C02R.8: Check catalog and teardown

The check invocation passes its discovered catalog into the existing run path, preserving managed bytes across group checks. Subscription update/remove does not replace those bytes or cancel an already started isolated group check, including profiles not yet checked. A new independent command discovers the current catalog; removed managed profiles no longer resolve unless present again as a valid profile. Manual files are captured at selection and composite dependencies are bound from that catalog. A new shared manager still independently discovers profiles and verifies the expected digest before startup. No persistent cache or change to profile identity/storage. Isolated check evaluates the guardian cleanup result after the session context exits; run retains native application status. Shared check does not own manager teardown.
