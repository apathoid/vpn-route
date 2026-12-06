# Подписки на proxy-профили (C02)

Подписка — дополнительный источник обычных sing-box proxy-профилей, не отдельный VPN-backend. Синхронизация только по явной команде, без sudo, daemon/timer и NixOS rebuild. Для запуска VPN сохраняются прежние требования установки и авторизации.

## Команды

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

Имя одной подписки — 1–64 ASCII символа (буква/цифра в начале, затем буквы, цифры, дефис, подчёркивание). URL вводится скрыто из терминала или читается из stdin; не передавайте его как аргумент или через команду с URL в истории shell. При stdin используйте приватный файл (0600), один URL без лишних непустых строк. Список показывает имя, число профилей, last success, last attempt, result. URL и UA не выводятся. Повторный add и update/remove несуществующего имени — ошибки. Изменение URL/UA: remove и новый add (имена могут измениться). Update --all выполняется последовательно, продолжает после ошибки, возвращает ненулевой статус при любом сбое.

## Поддерживаемые форматы и протоколы

| Формат | Поддержка |
|---|---|
| Plain URI list | Да |
| Standard / URL-safe Base64 URI list | Да, padded/unpadded |
| VLESS | UUID, TLS, uTLS, REALITY, Vision, supported transport |
| VMess | Base64 JSON v2, TLS и supported transport |
| Trojan | TLS и supported transport |
| Shadowsocks | SIP002 и legacy Base64 URI; встроенный `v2ray-plugin` (WebSocket, subset ниже) |
| Clash/Mihomo, Xray, sing-box full JSON | Нет |
| Известные неподдерживаемые схемы (hysteria/hysteria2/hy2, tuic, ssr, socks/socks5, wireguard, anytls) | Пропускаются с явным unsupported count; неизвестная схема или пустая запись — ошибка |

Ограниченный локальный конвертер на Python stdlib принимает TCP/raw, WebSocket, HTTP/H2, gRPC и HTTPUpgrade в пределах общего runtime contract. Неизвестные существенные параметры, небезопасные dial options, malformed supported entries и неоднозначные дубликаты отвергают всю синхронизацию. Явно распознанные неподдерживаемые возможности пропускаются согласно C02R.4 ниже. Нет импорта чужих маршрутов, DNS, TUN, selectors, nested downloads, внешних конвертеров. Пустая подписка или отсутствие поддерживаемых записей — ошибка, не команда удаления. Протоколы и schema проверяет native sing-box; проверка schema не проверяет доступность серверов.

VLESS share links: для обычного TLS при отсутствии fp используется chrome; REALITY требует fp и pbk, отсутствующий sni наследует hostname, sid может отсутствовать/быть пустым. Параметр `spx` (включая непустой SpiderX path) игнорируется только для REALITY: это Xray-specific fallback crawler behavior, не обязательное для успешной REALITY-аутентификации. sing-box его не воспроизводит; outbound, digest и logical name эквивалентного URI не меняются. Отсутствующий/пустой `pqv` допустим, непустой отклоняется с `REALITY post-quantum verification (pqv) is not supported`, поскольку дополнительная ML-DSA-65 verification не поддерживается и не должна молча отключаться. Остальные параметры, дубликаты и malformed values проверяются как прежде. Явный пустой packetEncoding сохраняется. Эти defaults не распространяются автоматически на VMess JSON или Trojan. QUIC доступен в ручном JSON, но не в URI converter.

HTTP: HTTPS, проверка сертификата/hostname CA bundle пакета, максимум 5 same-origin redirects, общий fetch deadline 30 секунд, 8 MiB payload, до 4096 URI, до 64 KiB на запись. Без редиректов на HTTP/другой origin, без proxy env, curl config file и автоматических повторов. Используется обычная сеть вызывающего пользователя. Native schema validation выполняется пакетами до 64 независимых outbounds и 512 KiB, с индивидуальной structural validation, уникальными синтетическими tags и отдельным общим deadline 60 секунд; реальных endpoint DNS lookup и VPN probes при синхронизации нет.

## State и стабильные имена

Хранилище: $XDG_STATE_HOME/vpn-route/subscriptions/<SHA256 canonical profileDir>/<NAME>.json, по умолчанию ~/.local/state. Managed directories 0700, JSON и lock 0600. Один JSON содержит URL, UA, safe timestamps/result и текущие нормализованные outbounds. Сохраняются только last known good profiles и metadata, не raw feed. Не копируйте этот каталог в Git, Nix store, публичные логи или backup без защиты.

Writer lock одной подписки охватывает fetch/parse/check/publish/remove; другие подписки независимы. Читатель открывает целый JSON, не ждёт fetch. Замена atomic, после ошибки до replace остаются прежние profiles; существующая подписка по возможности записывает safe failure metadata. Ошибка fsync после replace/unlink означает уже выполненное изменение с неподтверждённой durability. Нет истории или фоновой очистки.

Identity (C02R.7) — точный decoded label + protocol + source endpoint host + port; если label отсутствует, protocol + endpoint host + port. При смене credentials/TLS/transport сохранённой identity её logical name остаётся. Смена source host или port создаёт новую identity, даже при прежнем label. Повторяющиеся labels с разными endpoints поддерживаются. Дубликаты identity отвергаются (без эвристик). Slug нормализован в безопасный ASCII, коллизии получают детерминированный suffix; сохранённые identities удерживают slug. Все slugs предыдущего состояния резервируются до конца текущего update, даже если соответствующий identity удаляется. Новый identity не наследует старый slug в этой транзакции; счётчики added/removed считаются по identity. После полного исчезновения имени в предыдущих синхронизациях оно может появиться вновь (нет tombstone registry). Изменение label или protocol создаёт новую identity. Ручные профили не меняются; exact collision отклоняет публикацию. При создании конфликтующего ручного файла позже discovery отказывает, но subscription list/remove/update, status/stop остаются доступны. Документ проверяется целиком до объединения с каталогом, включая конечность JSON numbers и общий структурный контракт outbound. Коррумпированная подписка исключается из discovery с диагностикой; её можно удалить, не перезаписывая повреждённое состояние update.

Managed profiles имеют вид NAME/slug и видны обычному list/run/check/completion. Префикс subscription зарезервирован как команда; одноимённый существующий профиль запускается через явный run. Composite policy ссылается на тот же logical name, без специального вида backend. Если узел исчез, следующий запуск composite откажет; ссылки автоматически не переписываются.

## Сессии и безопасность

После получения snapshot профиль и его прямые composite dependencies не читаются повторно при компиляции. Digest использует именно эти bytes, для managed profiles — canonical outbound без timestamps/URL и display metadata. Shared manager при изменении digest откажет новой привязке до завершения старой сессии; можно запустить isolated отдельно. Update/remove не останавливают активный VPN. Изолированная групповая проверка `check` использует managed catalog, захваченный один раз в начале команды: update/remove не подменяют сохранённые bytes и не отменяют уже начатую проверку, в том числе ещё не проверенные профили. Новая независимая команда получает актуальный каталог; удалённый managed профиль больше не разрешается, если не появился снова как валидный профиль. Новый shared manager независимо проверяет snapshot/digest; manual profiles по-прежнему захватываются из файлов при выборе. `subscription remove` не является механизмом cancellation. status/stop работают по session identity; re-add того же logical name не отменяет проверку digest.

Оба proxy runtime используют один allowlist outbound и сохранение TLS SNI/HTTP authority при IP pin. Standalone root helper независимо захватывает caller-owned private file через nofollow dirfds, проверяет полный runtime shape, endpoint и допустимый transport, создаёт root-only копию; native check и run используют её. Composite сохраняет проверенный snapshot и sealed memfd. Опции произвольных paths/plugins/exec/dial overrides больше не принимаются в ручных standalone proxy. Для VLESS/VMess/Trojan endpoint_network ограничен tcp для stream transports или udp для ручного QUIC; для обычного Shadowsocks допустим tcp/udp/both, для plugin-профиля только tcp. Credentials всех outbounds никогда не служат источником slug. Полное известное auth value сопоставляется с label/slug (короткие значения — только при совпадении всего имени; substring только для значений длиной от 8 символов, включая нормализованные формы). Subscription URL остаётся приватным; обычные path/query components не являются credentials. Дополнительные кандидаты — значения явных auth query keys и последний path segment длиной от 12 символов, содержащий не только ASCII-буквы. Это ограниченное правило, не доказательство секретности и не универсальный secret detector. Возможны консервативные отказы и необнаруженные произвольные секреты. Не меняйте sudo policy. Логи sing-box check/run не выводятся в proxy путях. CLI передаёт только фиксированные безопасные причины по стадиям, включая отказ root validation, TUN startup и digest mismatch. Standalone readiness требует живого sing-box, TUN и native Box.Start completion event до optional connectivity probe. Это не handshake.

Native acceptance не заменяется успешным build/schema check. Реальная проверка требуется на согласованной NixOS VM: add с приватным URL, list, isolated/shared run и два attachments, update/remove во время работы, changed digest refusal, composite WG/AWG/proxy в обеих ролях, DNS и egress, остановка backend и fail-closed, cleanup. См. [STATUS](roadmap/STATUS.md) и [acceptance matrix](../tests/ACCEPTANCE_MATRIX.md).

## Совместимость legacy state v1 (C02R.2, обновлено C02R.7)

Структурная проверка JSON, identity consistency, ownership и outbound contract отделена от политики публичных имён. Валидный C02 v1 читается без перезаписи; effective identity вычисляется по сохранённому label и endpoint. Успешный явный update атомарно публикует v2, сохраняя slugs и digest неизменившихся bytes; отказ сохраняет v1 и profiles (failure metadata может обновляться). Discovery проверяет публичные имена целого документа отдельно: если обнаружено очевидное sensitive имя, каталог этой подписки не публикуется, выводится только фиксированная причина и имя подписки. `subscription list`, `update` и `remove` остаются доступны. Update с новым безопасным набором восстанавливает discovery; оставшийся sensitive identity/slug приводит к атомарному отказу, не скрытому переименованию. Повреждённый или unsafe JSON не становится доступным для update. Старые профили с обычными URL components не скрываются.

## C02R.4 — смешанные подписки и Shadowsocks plugin

SIP002 `plugin=v2ray-plugin%3Btls%3Bhost%3Dws.example%3Bpath%3D%2Fws%3Bmux%3D0` преобразуется в native Shadowsocks outbound с `plugin: "v2ray-plugin"`, каноническими `plugin_opts` и `network: "tcp"`. Не используется внешний executable. Обычный SIP002/legacy SS не меняет транспорт. Legacy URI с query extensions не поддерживается.

| Option | Поддерживаемая семантика |
|---|---|
| mode | websocket (default); quic/hysteria2 распознаны, но вне scope |
| tls | Flag без значения; проверка TLS включена; SIP002 использует source default, manual native JSON требует явный host |
| host | ASCII hostname/IPv4, без порта; для non-TLS default cloudfront.com |
| path | Начинается с /; default /, без пробельных/управляющих символов и fragment; корректные percent escapes остаются частью path |
| mux | 0 отключает native wrapper; 1 (default) включает. Значения >1 — unsupported, не заменять количеством соединений |

Для manual native JSON отсутствие host при TLS не сохраняет исходные SNI и HTTP Host одновременно при IP pinning; такая конфигурация unsupported. Для SIP002 URI с v2ray-plugin материализуется source default cloudfront.com согласно оригинальному plugin. Опции перечисляются в фиксированном порядке, эквивалентные native defaults нормализуются. Один URI percent decoding; Допустим один завершающий разделитель после опции; SIP003 escaping с backslash, embedded equals, дубликаты и неоднозначные значения отвергаются. Ограничения 4096 bytes и 16 options; неизвестные keys и небезопасные options — fatal. Не допускаются server mode, custom certificates/keys, TLS bypass, dial/bind overrides, произвольные executable. Распознанные obfs-local/simple-obfs, некоторые известные варианты transport/fast-open/mux пропускаются, остальные неизвестные варианты не объявляются автоматически supported или safe. Для manual JSON разрешается тот же subset; unsupported всегда reject. Native outbound/endpoint permissions TCP-only; отдельные multiplex и udp_over_tcp с plugin не поддерживаются. UDP приложений блокируется; composite policy с обычным UDP DNS upstream через такую роль отклоняется при компиляции и независимой root validation. Используйте существующий DoH upstream для этой роли, без автоматического изменения DNS.

Conversion: supported импортируется, recognized unsupported учитывается в summary с агрегированными фиксированными причинами, invalid (включая неизвестные параметры, нарушение security policy, malformed entry и неожиданную ошибку) отклоняет sync целиком. Для известных неподдерживаемых протоколов проверяется прежний ограниченный envelope, а для skipped capability известного поддерживаемого протокола проверяются обязательные endpoint/auth и разобранные параметры до решения о skip. Поддерживаемые профили проходят structural/native schema validation. При update identity пропущенной записи вычисляется по единому endpoint-aware contract (C02R.7); совпадение с сохранённой identity или неоднозначный дубликат приводит к отказу и сохранению last known good. Новые unsupported могут пропускаться, исчезнувшие записи удаляются как раньше. Нет registry пропущенных, fuzzy matching или частичного слияния старого snapshot. Skip reasons и transient identities не сохраняются в state. Все URI credentials остаются приватными; известные auth values пропущенных разобранных записей также участвуют в проверке публичных имён. Поддержка конкретной реальной подписки и handshake требуют native acceptance.

## C02R.5 — source format compatibility

VLESS/Trojan WebSocket URI может содержать избыточный URI path вне query только если непустой query path точно совпадает с ним после однократного декодирования. URI path декодируется как URI, не form (literal + сохраняется); query декодируется один раз существующим parser. Нет fallback с URI path, повторного decoding или нормализации dot segments/case/trailing slash. Конфликт, отсутствие query path, malformed escape, duplicate query parameter или дополнительный path для другого transport — fatal. Эквивалентные представления формируют тот же outbound/identity/digest.

SIP002 v2ray-plugin с tls без host получает явный host=cloudfront.com (source HTTP Host и TLS SNI). Manual native JSON остаётся строгим. Один trailing separator после option допустим; пустые промежуточные keys, несколько trailing separators и backslash/embedded equals отвергаются. Известные source-only fastOpen, loglevel (debug/info/warning/error/none или empty, case-insensitive), disableAccessLog распознаются как unsupported; fastOpen/disableAccessLog presence flags с ограниченными формами значений, не игнорируются. Отдельный transport password допускается только при распознанном unsupported hysteria2 plugin mode, учитывается временно в secret checks, не сохраняется. WebSocket password option не принимается. Privileged parser не допускает source-only extensions.

All unsupported отличается от empty/malformed payload: failure включает агрегированные skip reasons. При previously supported → unsupported или ambiguous identity failure содержит индекс, known protocol и fixed reason, без provider label. На этапе C02R.5 state v1 и update semantics оставались неизменными; C02R.7 вводит v2 и endpoint-aware matching. Каждая ожидаемая conversion validation branch имеет фиксированную безопасную причину; неожиданная ошибка даёт общий safe fallback. Native validation по-прежнему пакетная; диапазон entries может включать пропуски между проверяемыми entries.

## C02R.6 — composite DNS payload compatibility

Правило TCP-only plugin из C02R.5 распространяется на все валидированные native proxy outbounds с ограничением network. Отсутствующее network или [] означает TCP+UDP; "tcp"/["tcp"] — только TCP, "udp"/["udp"] — только UDP, список обоих — оба. Это не endpoint_network. Для явно TCP-only role обычный IPv4 DNS отклоняется (используйте DoH); для UDP-only role DoH отклоняется (используйте совместимый plain DNS). Проверяются фактические default/split DNS assignments; роль без назначенного upstream не ограничивается. Manual profile с ранее допускавшейся несовместимой DNS policy теперь отклоняется при compilation и root validation. Без автоматического изменения policy; это проверка необходимой capability, не доказательство reachability или TCP fallback для plain DNS. Standalone и subscription converter/state не менялись.

## C02R.7 — Endpoint-aware identity и state v2

Labeled identity: [label, protocol, server, str(port)]; unlabeled: [protocol, server, str(port)]. Endpoint берётся из нормализованного source outbound, без DNS resolution, runtime pin, auth values, transport или индекса URI. Одинаковый label/protocol с разными host/port допускается. Точная duplicate identity отклоняет весь sync (включая идентичные outbounds). Slug base для labeled остаётся label, unlabeled — прежний protocol/endpoint fallback; прежние slugs удерживаются retained identities, новые используют прежний deterministic hash suffix и резервирование всех предыдущих slugs в текущей транзакции. Никакого fuzzy matching и tombstones. Замена endpoint означает added+removed, старый composite reference может перестать разрешаться; в последующей транзакции свободное имя может появиться вновь.

State v1: labeled length 2, unlabeled length 3. State v2: labeled length 4, unlabeled length 3. Оба строго проверяются на согласованность с outbound и дубликаты; effective identity старого документа вычисляется только после проверки. Новый add и успешный update публикуют v2 под прежним writer lock через atomic replace. Read-only list/completion/run/check не переписывают v1, remove доступен. Failure сохраняет старую версию и profiles, может обновить failure metadata; upgrade сам по себе не считается изменением outbound, digest или counters. **Rollback:** старые сборки не поддерживают v2, автоматического downgrade и автоматических credential backups нет.

Parsed unsupported capability использует ту же identity: новый endpoint с тем же label можно пропустить, переход конкретной retained identity в unsupported или конфликт supported/skipped/duplicate skipped отклоняет sync. Исчезновение старого endpoint и появление другого unsupported endpoint — обычное удаление старого. Known unsupported protocols остаются вне matching. Public-name checks исходного label (или unlabeled host), slug и всех известных auth values, включая transient skipped credentials, сохранены. Active sessions используют прежние captured bytes, identity metadata в digest не входит.
