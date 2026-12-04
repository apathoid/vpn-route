# vpn-route

Единый Linux CLI для запуска приложений в network namespace с выбранной VPN-маршрутизацией. Использует vopono, WireGuard, AmneziaWG и sing-box; не меняет default route хоста ради запуска приложения.

## Возможности

- WireGuard, AmneziaWG (userspace), VMess, VLESS, Trojan, Shadowsocks.
- Shared namespace для приложений одного профиля или отдельный `--isolated`.
- Составной профиль из двух VPN: default + IPv4 split routes, split DNS и DoH.
- Прямые stdin/stdout/stderr и controlling TTY; команда выполняется от обычного пользователя.
- Динамическое обнаружение профилей, `status`, `check`, `stop`, `gc`, Bash/Zsh completion.

**Границы:** текущая интеграция рассчитана на NixOS/Linux, IPv4, vopono daemon и существующую nftables-цепочку `inet filter forward`. Составные профили экспериментальные. Network namespace — не sandbox файлов, IPC или приложений. Реальная проверка kill switch и привилегированного helper обязательна на целевой системе; см. [безопасность](docs/SECURITY.md) и [STATUS](docs/roadmap/STATUS.md).

## Установка на NixOS

Добавьте input в свой системный `flake.nix`:

```nix
inputs.vpn-route = {
  url = "github:apathoid/vpn-route";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

В `modules` вашего `nixosSystem` (где `inputs` доступен):

```nix
modules = [
  inputs.vpn-route.nixosModules.default
  {
    services.vpn-route = {
      enable = true;
      users = [ "alice" ]; # замените на своё имя пользователя
      profileDir = "/mnt/vpn/profiles";
    };
  }
];
```

Существующий модуль или дублирующий vopono daemon нужно удалить. Перед переключением закройте текущие VPN-сессии. Убедитесь, что firewall совместим с [требованиями](docs/NIX_AND_CI.md). Примените конфигурацию обычным способом (`nh os switch` или `sudo nixos-rebuild switch --flake ...`). Не копируйте реальные VPN-профили в репозиторий или Nix store.

```bash
systemctl status vopono-daemon
vpn-route list
vpn-route run work -- zsh
vpn-route run --isolated personal -- firefox --no-remote
vpn-route check personal
vpn-route status
vpn-route stop work
```

`nix build github:apathoid/vpn-route#vpn-route` и `nix run github:apathoid/vpn-route -- --help` доступны для сборки/справки. Само по себе получение пакета не настраивает sudo, daemon и firewall; для реального запуска нужен модуль или эквивалентная проверенная настройка. При изменении `profileDir` используйте системный `vpn-route`, собранный модулем, а не пакет с другим store path.

## Документация

| Раздел | Содержание |
|---|---|
| [PRODUCT](docs/PRODUCT.md) | Концепция, возможности, нецели |
| [CONFIGURATION](docs/CONFIGURATION.md) | Форматы и поиск профилей, split routing и DNS/DoH |
| [CLI](docs/CLI.md) | Запуск, shared lifecycle, диагностика, completion |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Владение, границы компонентов, жизненный цикл |
| [SECURITY](docs/SECURITY.md) | Привилегии, kill switch, ограничения |
| [DIAGNOSTICS](docs/DIAGNOSTICS.md) | Диагностика, проверка и troubleshooting |
| [NIX_AND_CI](docs/NIX_AND_CI.md) | Flake, NixOS, разработка и CI |
| [DECISIONS](docs/DECISIONS.md) | Архитектурные решения и компромиссы |
| [STATUS](docs/roadmap/STATUS.md) | Фактическое состояние и незакрытая приёмка |

Примеры без реальных секретов: [`examples/`](examples/). Правила разработки: [CONTRIBUTING](CONTRIBUTING.md), [AGENTS](AGENTS.md). История изменений: [CHANGELOG](CHANGELOG.md).

## Лицензия

[GNU General Public License, version 3](LICENSE) — существующая лицензия репозитория сохранена.

## Ручные подписки proxy (C02)

```sh
vpn-route subscription add provider  # скрытый ввод HTTPS URL
vpn-route subscription update provider
vpn-route subscription list
vpn-route list
vpn-route run provider de-reality -- firefox
```

Поддерживаются URI и Base64 URI lists (VLESS/REALITY, VMess, Trojan, Shadowsocks). Обновление только вручную, без остановки активных VPN. [Подробности и ограничения](docs/SUBSCRIPTIONS.md). Native acceptance см. в [STATUS](docs/roadmap/STATUS.md).
