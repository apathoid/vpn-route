# STATUS — C02 implementation / C01 historical evidence

## C02 — implemented; native acceptance pending (2026-12-04)

Implementation baseline: `ba519135124a9bba17e6951ac7fdbf3b0f82c3e7`. Planning HEAD: `59a61b10c90c2c33582deca76f343f5a34d5db1e`. Branch: `feature/proxy-subscriptions`. Directive: [C02_PROXY_SUBSCRIPTION_MANAGEMENT.md](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md).

C02.0–C02.7 implementation includes local URI conversion, atomic private state, manual sync CLI, unified catalog, profile/dependency snapshots, independent root-side proxy validation/check-use binding, package/docs and regression coverage. No automatic update, new backend/service/sudo permission or nixpkgs lock change. Current code checkpoint: `5284ae69e4dda4611c83d4f79a7ded999862046a` (includes final affected-path readiness marker privilege drop).

### Observed evidence

- Final code checkpoint `5284ae69e4dda4611c83d4f79a7ded999862046a`: [CI 47380723059](https://github.com/apathoid/vpn-route/actions/runs/47380723059), both jobs SUCCESS, 191/191 in runner and Nix, 17 flake checks, native schema PASS, package build and lock diff PASS. Subsequent commits are documentation only.
- CI [47380359321](https://github.com/apathoid/vpn-route/actions/runs/47380359321), commit `822b24f451ff21c699bb02d61d80a62b99c00f06`: regression and nix jobs SUCCESS; `bash scripts/check.sh` 191/191, 38 new tests relative to C01, Python 3.12.16; Nix regression 191/191 with Python 3.14.8; AST/JSON/Bash checks, locked flake check, package build, module evaluation, installed smoke, lock unchanged. No native privileged network checks executed.
- Native sing-box **schema only**: locked sing-box 1.14.4 (with_utls, Go 1.26.10, linux/amd64), VLESS REALITY/Vision, VMess WS/TLS, Trojan gRPC/TLS, SS synthetic configurations PASS. No handshake or real endpoint.
- Real local HTTPS fixtures: CA/hostname rejection, same-origin redirect, UA, size, HTTP error/empty/downgrade; mocked/fake child fixtures for timeout, redirect limit, secret transport. No external URL or real credentials.
- Process/filesystem fixtures: flock, interruption before replace, durability uncertainty after replace, reader on old inode, corruption, unsafe mode/symlink, last good, no-op digest, identity and collisions. Rootless AF_UNIX shared manager remains active during update/remove; changed expected digest rejected before launch. Composite snapshot compiles two old managed outbounds after removal. Existing WG/AWG/proxy composite and session regressions retained.
- Rootless independent proxy validation: full standalone config comparison, endpoint/network mismatch, nested unsafe options, nofollow/fstat capture, replacement after capture, existing sealed memfd composite tests. This is not a native privilege proof.
- Locked dependencies observed in CI: nixpkgs `f9a75f41be3a74eab55d3a7679d34ad6cc0da977`, curl 8.22.0, vopono 1.0.1, wireguard-tools 1.0.20260223, amneziawg-tools 3.1.20260812, amneziawg-go 3.1.20260828, dnsmasq 2.93, nftables 1.1.7, iproute2 7.2.0, OpenSSL 3.5.9 (test/TLS). Converter project-local GPLv3 Python stdlib; no third-party converter. See [DECISIONS](../DECISIONS.md).
- Local environment lacked Nix and direct Git connectivity; changes and CI evidence via GitHub API. Intermediate failures: Nix sudo assertion string context (fixed assertion only), NSS mock fake paths (adjusted test boundary), schema fixture relative path, TLS fixture import and missing Content-Length (fixed). No privileged network test on local host.

### Acceptance assessment

| IDs | Assessment | Evidence / remaining |
|---|---|---|
| A01–A08 | PASS (rootless / Nix) | Existing regression and package/module/smoke checks; system activation separate |
| A09–A12 | UNVERIFIED | Native tunnel, egress/DNS, fail-closed, lifecycle/TTY |
| A13 | PARTIAL | Synthetic fixtures and unchanged sudo module, package evaluation PASS; actual system/store and native authority audit pending |
| A14 | UNVERIFIED | Independent adversarial privileged audit/VM checks outstanding; WG/AWG pre-existing file/marker handling not audited in C02 |
| A15 | PASS (fixture) | add/list/remove, failed/duplicate add, private stdin and mocked hidden prompt |
| A16 | PASS (fixture) | Real loopback HTTPS + fake-child/redirect/bounds/timeouts |
| A17 | PASS (fixture) | Four URI schemes, plain/Base64, malformed/unsupported, golden fields |
| A18 | PASS (schema) | Native locked sing-box check and golden REALITY/Vision/TLS/transport fixtures; real handshake A30 |
| A19 | PASS (fixture) | Reorder, rotation/endpoint, collision and duplicate rejection |
| A20 | PASS (fixture) | Atomic publication, interrupted writer, durability exception |
| A21 | PASS (fixture) | HTTP/parse/schema failure leaves last good; no-op digest |
| A22 | PASS (primitive fixture) | Process lock/reader independence; full CLI interleavings not exhaustively tested |
| A23 | PASS (fixture) | Private scopes, modes/symlinks, manual collision/recovery |
| A24 | PASS (fixture) | Existing list/run/check/completion + managed discovery, reserved command and management conflict |
| A25 | PARTIAL | Shared attachment/update/remove/status and digest refusal observed; dedicated managed isolated and deleted active stop scenarios not fully exercised, native lifecycle UNVERIFIED |
| A26 | PARTIAL | Composite same-subscription snapshot after update/remove and manager mismatch tested; exhaustive managed WG/AWG pairings/roles and forced startup interleavings pending |
| A27 | PARTIAL / native UNVERIFIED | Rootless capture/contract/secret fixtures and sealed memfd; independent native A14 negative tests not run |
| A28 | PASS (fixture) | Sequential update all, independent failures and offline list/management |
| A29 | PASS on tested checkpoint | Locked flake/package/module/smoke/schema and regression jobs |
| A30 | UNVERIFIED | No approved VM, private REALITY URL or real backend egress/DNS/guard evidence |

Do not treat as production-ready. C02 acceptance is not fully closed. Next: independently review the privileged boundary and missing rootless scenarios; agreed native test VM for A09–A14/A27/A30, including actual Xeovo or equivalent REALITY, two shared attachments, isolated, update/remove, composite WG/AWG in both roles, DNS/egress/guard and teardown. No real credentials in Git/CI. See [acceptance matrix](../../tests/ACCEPTANCE_MATRIX.md).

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
