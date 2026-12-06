# CLI и жизненный цикл

## Запуск

```bash
vpn-route list
vpn-route run wrk zsh
vpn-route run wrk -- firefox-wrk
vpn-route run --isolated wrk -- curl https://ifconfig.me
vpn-route run xeovo-uk -- firefox --no-remote
vpn-route run vless-eu -- curl --noproxy '*' https://1.1.1.1/cdn-cgi/trace
vpn-route status
vpn-route check wrk  # HTTPS-проверка через новый временный туннель
vpn-route stop wrk  # если сейчас нет подключённых приложений
vpn-route gc
```

### Универсальная команда `status`

`vpn-route status` показывает **все активные сессии данного каталога профилей**:
общие (`shared`) и изолированные (`isolated`). Каждая сессия выводится
отдельной строкой, поэтому несколько `--isolated` одного профиля не
объединяются:

```bash
vpn-route status                 # все активные сессии
vpn-route status --shared        # только общие сессии
vpn-route status --isolated      # только изолированные сессии
vpn-route status --help          # справка
```

Столбцы: `PROFILE`, `MODE`, `PROTOCOL`, `NAMESPACE`, `ENDPOINT`. Для sing-box
показывается конкретный протокол (`vmess`, `vless`, `trojan`, `shadowsocks`),
для WireGuard — `wireguard`, для AmneziaWG — `amneziawg`.

Общие сессии обнаруживаются через их живые Unix-сокеты. Изолированные
регистрируются **после готовности туннеля** в приватной директории
`$XDG_RUNTIME_DIR/vpn-route/isolated/` и удаляются после завершения команды.
При каждом выводе `status` изолированные записи проверяются по PID,
времени запуска процесса и существованию именованного network namespace;
устаревшие записи удаляются из реестра, без изменения сетевых правил.
Команде `status` не нужны `sudo`, DNS или запуск VPN.

Команда не показывает сторонние namespaces. После аварийного завершения родительского процесса можно использовать `vpn-route gc` для очистки остаточных хостовых nftables-правил — `status` их не изменяет.

### Совместное использование namespace и время запуска

**По умолчанию — `--shared`.** Две независимые команды `vpn-route run wrk ...` используют **один** namespace, пока shared manager удерживает namespace. Например, одновременно запущенные через профиль `wrk` Firefox и dev-сервер смогут обращаться друг к другу через `localhost` в рамках этого namespace. Разные профили и пользователи разделяются. Команда `--isolated` создаёт независимый namespace и уничтожает его при завершении соответствующего приложения.

Общий менеджер — непривилегированный процесс пользователя; он создаётся при первом запуске и держит VPN и правила FORWARD только пока это необходимо. Каждый CLI хранит открытым соединение с Unix-сокетом менеджера на время работы приложения. Когда закрывается **последнее** приложение, начинается 30-секундный idle timeout (по умолчанию), после чего ресурсы очищаются. Диагностические `vpn-route status` и управляющие `vpn-route stop` используют отдельные типы соединений и **не сбрасывают** этот таймер. Даже незавершённое подключение к сокету не учитывается как приложение. При аварийном завершении CLI ядро закрывает файловый дескриптор, а менеджер освобождает attachment по EOF. Длительность настраивается переменной `VPN_ROUTE_SHARED_IDLE_SECONDS` при **первом** запуске менеджера. Например, `VPN_ROUTE_SHARED_IDLE_SECONDS=90 vpn-route run wrk zsh`. Чтобы остановить простаивающую сессию немедленно, используй `vpn-route stop wrk`. Команда откажется завершать общую сессию, пока работают другие приложения.

После обновления конфигурации NixOS уже запущенный менеджер продолжает работать со **старой версией протокола** до завершения. Чтобы новое поведение применилось к действующему профилю, сначала закрой его приложения и дождись автоматического удаления (не полагаясь на состояние старого процесса) либо выполни `vpn-route stop ИМЯ`, если приложений больше нет. После следующего `vpn-route run` запустится новый менеджер.

При повторном присоединении не выполняются повторно DNS lookup endpoint, WireGuard handshake, sing-box start, nftables и health probe — приложение запускается сразу через `ip netns exec` (после безопасного сброса привилегий). Если профиль изменился, уже работающий туннель **не подменяется**; закрой приложения и дождись освобождения сессии либо используй `--isolated`.

Холодный старт тоже сокращён: по умолчанию готовность означает, что настроен kill switch и root-helper; обязательная внешняя HTTPS-проверка отключена. Это **не гарантирует**, что удалённый peer уже ответил, но прямой fallback остаётся заблокированным. Для строгой проверки перед запуском укажи `VPN_ROUTE_PROBE_URL=https://1.1.1.1/cdn-cgi/trace`. Эта проверка действует лишь при создании туннеля; для повторного присоединения она не запускается.

Чтобы понять, на что тратится время, выполни `VPN_ROUTE_DEBUG_TIMING=1 vpn-route run --isolated wrk zsh`. Выводятся длительности подготовки/резолвинга и инициализации сетевой среды. Логи общего менеджера находятся в приватном `$XDG_RUNTIME_DIR/vpn-route/`.

**NSS-изоляция больше не включается по имени профиля.** Одиночные WireGuard, AmneziaWG и proxy-профили по умолчанию запускаются без `bubblewrap`-изоляции NSS. Для профиля, которому нужно скрыть хостовые сокеты `nscd`, укажи `vpn-route run --nss-isolate ИМЯ_ПРОФИЛЯ -- КОМАНДА`: скрываются только `/run/nscd` и `/var/run/nscd`, без маскирования системного resolver. Для составных профилей NSS-изоляция включена по умолчанию по **типу backend** (`composite`), чтобы защитить split DNS; `--no-nss-isolate` её отключает, но может позволить обход корпоративной DNS-политики. Флаг применяется к запускаемому приложению, не изменяя сам VPN-туннель или shared namespace.

Ранее существовавшие флаги `--tty` и `--no-tty` принимаются для совместимости, но больше не создают и не отключают дополнительный PTY: **весь пользовательский ввод всегда идёт напрямую**. Для интерактивного shell терминал должен быть исходно интерактивным.

## Справка и автодополнение Bash/Zsh

CLI теперь показывает полную справку, не запуская VPN:

```bash
vpn-route --help             # обзор всех команд
vpn-route help run           # параметры запуска
vpn-route run --help         # эквивалент предыдущей команды
vpn-route list --help
vpn-route status --help
vpn-route check --help
vpn-route stop --help
vpn-route gc --help
```

`run` принимает `--shared` (по умолчанию), `--isolated`, `--nss-isolate`,
`--no-nss-isolate`. Устаревшие `--tty` и `--no-tty` принимаются ради
совместимости, но ничего не меняют: TTY всегда наследуется напрямую.
Опции `vpn-route` должны идти **перед** путём профиля; всё после его
последнего компонента и необязательного `--` передаётся приложению без
изменений.

Комплишены устанавливаются вместе с пакетом автоматически:

- Bash: `$out/share/bash-completion/completions/vpn-route`
- Zsh: `$out/share/zsh/site-functions/_vpn-route`

После `nh os switch` открой новый shell. Требуются включённые стандартные
completion-механизмы (`programs.bash.completion.enable` для NixOS Bash,
`programs.zsh.enableCompletion` либо пользовательский `compinit` для Zsh).
NixOS-модуль подключает `/share/bash-completion` и `/share/zsh` к системному
профилю. Можно проверить установку командой:

```bash
ls /run/current-system/sw/share/bash-completion/completions/vpn-route
ls /run/current-system/sw/share/zsh/site-functions/_vpn-route
```

Примеры Tab:

```text
vpn-route <TAB>                 # run, list, status, check, stop, gc, профили и help
vpn-route run --<TAB>           # параметры run
vpn-route run wr<TAB>           # плоский профиль
vpn-route run mul<TAB>          # имя группы mullvad
vpn-route run mullvad mul<TAB>  # профиль внутри группы
vpn-route run xeovo europe <TAB> # профиль на втором уровне вложенности
vpn-route stop mullvad <TAB>     # профиль для остановки
vpn-route stop wr<TAB>           # плоский профиль для остановки
vpn-route check --<TAB>          # параметры проверки
vpn-route check mul<TAB>         # имя профиля или группы
vpn-route run wrk -- fir<TAB>   # исполняемые программы из PATH
vpn-route run wrk -- ./scr<TAB> # исполняемые пути в текущем каталоге
```

Список профилей **динамический** — при добавлении файлов или подкаталогов
любой глубины внутри `wireguard/`, `amneziawg/`, `proxy/` или `routes/` достаточно следующего нажатия
Tab, без `nh os switch`.
Completion вызывает скрытый read-only интерфейс `vpn-route __complete`, который
не создаёт namespace, не требует `sudo` и не выполняет DNS-запросов.
После имени исполняемой программы используются обычные дополнения файлов,
а не принудительная обработка аргументов дочернего приложения.

## Ручная синхронизация подписок

`subscription add NAME [--url-stdin] [--user-agent UA]`, `subscription list`, `subscription update NAME`, `subscription update --all`, `subscription remove NAME`. Для URL — скрытый terminal input или явный stdin. Нет сетевых действий при list/completion/remove. Все управляемые профили видны обычному list/run/check. [Примеры и семантика](SUBSCRIPTIONS.md).
