# Nix, установка и CI

## Flake

- `packages.x86_64-linux.{default,vpn-route}` — CLI, immutable helpers и shell completion.
- `apps.x86_64-linux.{default,vpn-route}` — entrypoint CLI.
- `devShells.x86_64-linux.default` — Python, Bash, coreutils, ShellCheck, Git.
- `checks.x86_64-linux` — regression suite, package build, installed smoke, module evaluation.
- `nixosModules.{default,vpn-route}` — alias одного NixOS-модуля, использует `pkgs` системы (возможен `inputs.nixpkgs.follows = "nixpkgs"`).

Lock pin заимствован из reference Role Orchestrator; не обновлять произвольно ради успешной сборки. Совместимость конкретных версий vopono, sing-box, amneziawg-tools и amneziawg-go должна быть подтверждена отдельно. Целевая архитектура initial flake — x86_64-linux. Сам модуль не ограничивает список архитектур, но остальные не проверены.

## NixOS

Включить модуль как в [README](../README.md). Параметры `services.vpn-route.enable` (default false), `users` (по умолчанию никому не выдаются полномочия; при enable нужен явный список non-root user names), `profileDir` (default `/mnt/vpn/profiles`, абсолютный строковый путь вне store). Если профильный каталог является symlink на store, проверка строкового префикса не обнаружит это; хранение данных вне store — ответственность администратора. Убедитесь, что реально установленный package и sudo rule относятся к одному store path. Используйте один `vopono-daemon`, удалите конфликтующие объявления. При переходе со старого локального модуля UID 1000 больше не предполагается. Не используйте параллельно два независимых модуля; завершите активные сессии перед обновлением/restart.

Нужен работающий daemon, NixOS sudo wrapper `/run/wrappers/bin/sudo`, Linux network namespaces, TUN, kernel WireGuard (для обычного WG), user namespace/bubblewrap для NSS isolation, nftables. Проверьте `sudo nft list chain inet filter forward`: в исходной конфигурации существовала chain с `policy drop`. Модуль намеренно не навязывает nftables/firewall/NAT policy. Если chain отсутствует или другой firewall переопределяет политику, не включайте туннель до согласованной настройки. Не создавайте blind allow-all rule.

Установка пакета отдельно — для build/help/completion; без эквивалентной настройки daemon и sudo запуск туннеля не готов. Default profileDir пакета совпадает с историческим; модуль может собрать другой derivation. `VPN_ROUTE_PROFILE_DIR` подставляется wrapper-ом, а не пользовательским CLI-флагом. Не меняйте `VPN_ROUTE_*_BIN` как public extension API.

## Локальные проверки

```bash
nix develop
bash scripts/check.sh
nix flake check --no-update-lock-file --print-build-logs
nix build --no-update-lock-file .#vpn-route
nix run --no-update-lock-file . -- --help
```

Без Nix: Python 3, Bash, Linux/PTY и стандартные coreutils. `bash scripts/check.sh` выполняет полный unittest discovery, AST parse, JSON sample validation и Bash syntax. Пакет `writeShellApplication` применяет shellcheck при сборке, с существующим узким исключением SC2016 в root helper. Не отключать предупреждения без конкретного основания. Flake check не поднимает настоящие VPN, не меняет host firewall и не требует реальных секретов. GitHub Actions выполняет rootless regression и Nix checks; отсутствие нативной проверки = UNVERIFIED, а не PASS. Проверка установленного CLI отделена от unit-тестов. При обновлении lock проверять все checks и отсутствие неожиданного изменения lock после сборки.

Native acceptance отдельно в [матрице](../tests/ACCEPTANCE_MATRIX.md) и [DIAGNOSTICS](DIAGNOSTICS.md).

## C02

Новые модули подписок размещены в immutable Nix linkFarm; runtime использует Python stdlib, existing curl и sing-box, пакетный CA bundle. Новых runtime downloads, NixOS options, sudo permissions и service units нет. `checks.x86_64-linux.proxySchema` выполняет offline synthetic sing-box schema check с locked binary. Installed smoke включает subscription help/list/update --all/completion без записи XDG state. Это не native VPN handshake. `nixpkgs.follows` может изменить фактический backend и требует отдельной проверки. См. [STATUS](roadmap/STATUS.md).
