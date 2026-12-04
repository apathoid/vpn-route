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
| Shadowsocks | SIP002 и legacy Base64 URI; без plugins |
| Clash/Mihomo, Xray, sing-box full JSON | Нет |
| Другие протоколы | Пропускаются с явным unsupported count |

Ограниченный локальный конвертер на Python stdlib принимает TCP/raw, WebSocket, HTTP/H2, gRPC и HTTPUpgrade в пределах общего runtime contract. Неизвестные существенные параметры, небезопасные dial options, malformed supported entries и неоднозначные дубликаты отвергают всю синхронизацию. Нет импорта чужих маршрутов, DNS, TUN, selectors, nested downloads, внешних конвертеров. Пустая подписка или отсутствие поддерживаемых записей — ошибка, не команда удаления. Протоколы и schema проверяет native sing-box; проверка schema не проверяет доступность серверов.

HTTP: HTTPS, проверка сертификата/hostname CA bundle пакета, максимум 5 same-origin redirects, общий fetch deadline 30 секунд, 8 MiB payload, до 4096 URI, до 64 KiB на запись. Без редиректов на HTTP/другой origin, без proxy env, curl config file и автоматических повторов. Используется обычная сеть вызывающего пользователя. Native schema validation имеет отдельный общий deadline 60 секунд; реальных endpoint DNS lookup и VPN probes при синхронизации нет.

## State и стабильные имена

Хранилище: $XDG_STATE_HOME/vpn-route/subscriptions/<SHA256 canonical profileDir>/<NAME>.json, по умолчанию ~/.local/state. Managed directories 0700, JSON и lock 0600. Один JSON содержит URL, UA, safe timestamps/result и текущие нормализованные outbounds. Сохраняются только last known good profiles и metadata, не raw feed. Не копируйте этот каталог в Git, Nix store, публичные логи или backup без защиты.

Writer lock одной подписки охватывает fetch/parse/check/publish/remove; другие подписки независимы. Читатель открывает целый JSON, не ждёт fetch. Замена atomic, после ошибки до replace остаются прежние profiles; существующая подписка по возможности записывает safe failure metadata. Ошибка fsync после replace/unlink означает уже выполненное изменение с неподтверждённой durability. Нет истории или фоновой очистки.

Identity — точный decoded label + protocol; если label отсутствует, protocol + endpoint host + port. При смене credentials/endpoint сохранённой labeled identity её logical name остаётся. Дубликаты identity отвергаются (без эвристик). Slug нормализован в безопасный ASCII, коллизии получают детерминированный suffix; сохранённые identities удерживают slug. Удалённое имя может появиться вновь. Изменение label или protocol создаёт новую identity. Ручные профили не меняются; exact collision отклоняет публикацию. При создании конфликтующего ручного файла позже discovery отказывает, но subscription list/remove/update, status/stop остаются доступны. Коррумпированная подписка исключается из discovery с диагностикой; её можно удалить, не перезаписывая повреждённое состояние update.

Managed profiles имеют вид NAME/slug и видны обычному list/run/check/completion. Префикс subscription зарезервирован как команда; одноимённый существующий профиль запускается через явный run. Composite policy ссылается на тот же logical name, без специального вида backend. Если узел исчез, следующий запуск composite откажет; ссылки автоматически не переписываются.

## Сессии и безопасность

После получения snapshot профиль и его прямые composite dependencies не читаются повторно при компиляции. Digest использует именно эти bytes, для managed profiles — canonical outbound без timestamps/URL и display metadata. Shared manager при изменении digest откажет новой привязке до завершения старой сессии; можно запустить isolated отдельно. Update/remove не останавливают активный VPN. status/stop работают по session identity; re-add того же logical name не отменяет проверку digest.

Оба proxy runtime используют один allowlist outbound и сохранение TLS SNI/HTTP authority при IP pin. Standalone root helper независимо захватывает caller-owned private file через nofollow dirfds, проверяет полный runtime shape, endpoint и допустимый transport, создаёт root-only копию; native check и run используют её. Composite сохраняет проверенный snapshot и sealed memfd. Опции произвольных paths/plugins/exec/dial overrides больше не принимаются в ручных standalone proxy. Для VLESS/VMess/Trojan endpoint_network ограничен tcp, для Shadowsocks допустим tcp/udp/both. Не меняйте sudo policy. Логи sing-box check/run скрыты в proxy путях во избежание утечки сырой конфигурации; при ошибке проверьте параметры локально, не публикуйте секреты.

Native acceptance не заменяется успешным build/schema check. Реальная проверка требуется на согласованной NixOS VM: add с приватным URL, list, isolated/shared run и два attachments, update/remove во время работы, changed digest refusal, composite WG/AWG/proxy в обеих ролях, DNS и egress, остановка backend и fail-closed, cleanup. См. [STATUS](roadmap/STATUS.md) и [acceptance matrix](../tests/ACCEPTANCE_MATRIX.md).
