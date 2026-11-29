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
