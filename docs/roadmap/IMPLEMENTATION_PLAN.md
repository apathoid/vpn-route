# План развития

## C01 — импорт проекта и инфраструктура

Перенос Python/Bash runtime и regression suite из архива без поведенческого рефакторинга; структура, документация, nix flake + lock, конфигурируемый module, CI, acceptance matrix. Техническая приёмка: A01–A08, A13. Native A09–A12/A14 отдельно; не считать C01 native validated по CI.

## C02 — Proxy Subscription Management (PLANNED)

Ручное управление подписками как дополнительным источником обычных proxy profiles; локальная конвертация URI/Base64, атомарное обновление, согласованный snapshot для shared/isolated/composite, независимая privileged validation, VLESS + REALITY. Автообновление и systemd units вне scope. Implementation baseline: `ba519135124a9bba17e6951ac7fdbf3b0f82c3e7`; рабочая ветка `feature/proxy-subscriptions`; A15–A30. Подробный согласованный scope и инструкции исполнителю: [C02](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md). C02 не отменяет незакрытые native проверки C01.

## Следующие работы (не утверждённые изменения поведения)

1. Подтвердить locked build, module evaluation, package smoke и реальные native versions на NixOS. Выполнить целевые проверки каждого поддерживаемого backend, composite и TTY (A09–A12).
2. Провести отдельный audit privileged boundary и fail-closed lifecycle (A14), в том числе standalone WG/proxy configuration semantics, race/TOCTOU, sudo, firewall reload/crash и DNS/IPC bypass. Никакого расширения authority или ослабления guard ради доступности.
3. Исследовать совместимость с активным глобальным VPN/NetworkManager при изменении маршрутов: сначала доказать причину, затем согласовать минимальный scope. Не проектировать универсальный network manager заранее.
4. Декомпозировать `src/cli.py` только при обоснованной необходимости; не вводить registry/adapter framework без задачи. Дополнительные архитектуры, protocol support, migration и release policy — по отдельным решениям.

См. [STATUS](STATUS.md) и [матрицу](../../tests/ACCEPTANCE_MATRIX.md).
