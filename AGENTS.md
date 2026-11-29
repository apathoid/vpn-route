# vpn-route — архитектурный контракт

Проект импортирован из существующего Python/Bash приложения на базе vopono. Сохраняй действующие контракты и изучай текущие исходники; не переписывай runtime без конкретной причины. Источники требований — задача пользователя, предметные документы в `docs/` и фактическое состояние.

## Неизменяемые границы

1. **Backend-first.** Сначала выясни нативные возможности vopono, WireGuard/AWG, sing-box, iproute2, nftables и dnsmasq. Используй минимальный мост; не реализуй VPN-протокол, универсальный firewall или собственный DNS engine там, где достаточно существующего механизма. Различия backend локализуй, не лишай пользователей нативных возможностей без конкретного технического или security основания.
2. **Profile-agnostic.** Никаких специальных веток по именам профилей, VPN-провайдера, группам, UID или путям конкретного хоста. Идентичность профиля — логический путь + каталог; backend определяется форматом/типом. Действующие границы схемы explicit.
3. **Изоляция сетевого окружения — обязанность продукта.** Не изменяй глобальный VPN/default route хоста ради запуска команды. Не расширяй scope до sandbox файлов/IPC, OCI runtime или управления системой. Не обещай поддержанное поведение за пределами проверенной сетевой политики.
4. **Fail closed.** Не разрешай fallback direct или через неправильный tunnel. Не ослабляй guard, DNS policy, endpoint pinning или privilege drop ради доступности/зелёных тестов. При несовместимой среде — честная ошибка.
5. **Explicit privileged authority.** Только явно разрешённый immutable helper. Root independently validates inputs, ownership and lifecycle; user argv/environment исполняется только после privilege drop. Не расширяй sudo authority, не используй глобальный !use_pty, не исполняй произвольные shell hooks. Риски inherited baseline не замалчивай.
6. **Native application semantics.** Прямой controlling TTY, stdin/stdout/stderr, argv и exit code; не создавай новый PTY relay. Shared и isolated — явные режимы, а не принудительные стадии.
7. **Ownership/lifecycle.** Определи владельца namespace, tunnel backend, nftables rules, routes, PID, socket, FIFO, tmpfiles, DNS relay. Cleanup idempotent и scoped; не flush host firewall; не останавливай чужие процессы/сессии. Не смешивай status connection с attachment.
8. **Credentials вне исходников и store.** Реальные профили остаются внешними, mutable и private. Не публикуй исходные диагностические логи; fixtures только синтетические.
9. **Честная готовность.** Readiness, transport handshake, прикладная reachability, native routing/leak verification — разные факты. Разделяй regression verified, package verified и native integration verified. Не выдавай mocked test за end-to-end.

## Работа агента разработки

Runtime: Python stdlib и Bash, Nix flake для packaging/system integration. Перед существенными изменениями прочитай [STATUS](docs/roadmap/STATUS.md), [план](docs/roadmap/IMPLEMENTATION_PLAN.md), [REASONING](.agents/REASONING.md) и применимые инструкции `.agents/engineering/`, [архитектуру](docs/ARCHITECTURE.md), [безопасность](docs/SECURITY.md) и [матрицу](tests/ACCEPTANCE_MATRIX.md). До изменения установи owner, source of truth, lifetime, границы полномочий, пользовательский эффект и проверяемый критерий. Выбирай минимальное целостное решение. Не создавай искусственных workflow, новых registry или runtime layers только ради симметрии с Role Orchestrator.

Сохраняй чужие изменения. Не запускай реальные привилегированные сетевые проверки на непредназначенном хосте. Для них требуется явно согласованная среда, synthetic credentials и безопасный rollback. Unit/fixture tests запускать без root: `bash scripts/check.sh`; Nix checks — отдельная проверка.

## Консолидация знаний

- Новый/изменённый public contract → предметный документ в `docs/`; значимое продуктовое изменение → `CHANGELOG.md`.
- Архитектурное решение и отвергнутые альтернативы → `docs/DECISIONS.md` или ADR.
- Исполняемый контракт → регрессии и единая `tests/ACCEPTANCE_MATRIX.md`; native acceptance не заменять моками.
- Фактическое состояние, команда/exit, версия/commit/CI, следующий шаг и ограничения → `docs/roadmap/STATUS.md`. Historical PASS не подтверждает новый HEAD.
- Одноразовые traces и private logs → временное окружение, не Git. Долговременное знание консолидировать без дублирования нормативных текстов.

Не требуется раскрывать скрытые рассуждения. Достаточны краткое основание решения, проверяемые свидетельства, результат проверок и существенные ограничения. Эти инструкции относятся к coding agent, не превращать их в новые runtime gates.
