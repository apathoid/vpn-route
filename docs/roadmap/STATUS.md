# STATUS — C02 planning / C01 historical evidence

## C02 — PLANNED (2026-12-04)

Implementation baseline: `ba519135124a9bba17e6951ac7fdbf3b0f82c3e7`. Branch: `feature/proxy-subscriptions`. Directive: [C02_PROXY_SUBSCRIPTION_MANAGEMENT.md](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md). Planning only; no runtime changes, no new tests executed. A15–A30: NOT RUN / implementation pending. Manual sync only; automatic updates deferred. Converter, storage integration choice and native compatibility pending implementation evidence. Proxy privileged validation and snapshot consistency are required scope, not optional follow-ups. C01 historical results below are not evidence for C02. Next: implement C02 according to directive and record actual evidence; retain outstanding A09–A14.

## C01 repository bootstrap (historical)

**2026-11-29.** Импорт baseline из пользовательского архива `vpn-route.zip` (SHA-256 `3db08638eeac3b051e52b49d2ff7e371f004ceba922a839db420e73ded9a0680`, исходные файлы 2026-11-09). Runtime Python/Bash и completion сохранены byte-for-byte; tests перенесены с адаптацией путей и shebang тестовых fixtures. Изменены только packaging/system module, структура и документация. Не переносятся исторические verification logs, audit dumps, архивный SHA256SUMS и временные файлы: они не активная спецификация. Changelog консолидирует существенные изменения; оригинальный архив остаётся источником historical details.

## Evidence

- OBSERVED: `python -m unittest discover -s tests -q` в исходном архиве — 153/153, exit 0, Python 3.13 (Linux).
- OBSERVED: `bash scripts/check.sh` в новой структуре — 153/153, exit 0, AST parse Python, JSON examples и Bash syntax PASS; реальные локальные PTY/FIFO/AF_UNIX fixtures, не VPN E2E.
- SUPPORTED: источники runtime и completions идентичны исходному архиву; профильные примеры содержат placeholders, тесты — синтетические значения; реальные приватные profiles и исходные логи не включены. Не заменяет security audit.
- OBSERVED: target repository baseline `e6ba38cb19581ec47ba520ec907d4fd5056f4c4b` contains GPL v3 LICENSE; GitHub integration denied both blob creation and branch creation (HTTP 403). At preparation time the installation authorized only Role Orchestrator; no remote refs were modified. Before publication the user granted access to vpn-route, and the installation repository list confirmed it; the target HEAD and LICENSE were unchanged.
- UNVERIFIED: locked Nix package/apps/module, ShellCheck и CI до выполнения соответствующих checks; в локальном окружении Nix и ShellCheck отсутствуют. Lock pin взят из reference Role Orchestrator (`f9a75f41be3a74eab55d3a7679d34ad6cc0da977`), его VPN backend compatibility ещё не подтверждена.
- UNVERIFIED: реальный NixOS switch/daemon, WireGuard/AWG/sing-box, composite routes/DNS/DoH, actual nftables/kill switch, privilege boundary under adversarial input и global VPN coexistence. Не утверждать production readiness по baseline.

A01–A07: rootless regression PASS (объём тестов в матрице); A08: UNVERIFIED до Nix CI; A13: исходники проверены, module/store и authority native checks pending; A09–A12/A14: UNVERIFIED. [Acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md).

## Next

Сначала получить результаты CI конкретного commit и зафиксировать native versions; при необходимости устранить packaging defects без изменения поведения. Затем native test VM и independent privileged audit. Вопрос совместимости при включении global VPN — отдельное исследование (без отключения guard). Существующий `LICENSE` из начального GitHub-коммита сохранён побайтово (GNU GPL v3). [Implementation plan](IMPLEMENTATION_PLAN.md).
