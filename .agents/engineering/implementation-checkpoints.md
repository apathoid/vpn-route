# Implementation checkpoints

- Сохраняй CLI/options/argv/TTY и совместимость профилей, если изменение контракта не согласовано.
- Проверяй inputs на нужной trust boundary, scoped firewall, ordering: guard до разрешения приложению/host forwarding, cleanup после ошибки/termination. Не пропускай privilege drop; не исполняй user shell с root.
- Тестируй normal и failure paths, shared attach/detach/status/stop, повторный запуск и stale resources там, где затронуты. Моки не заменяют реальный backend.
- Привилегированные проверки только в специально согласованной среде. Не изменяй host networking/credentials для достижения зелёного теста. Проверяй Nix packaging и module separately.
- Консолидируй знания по AGENTS, не добавляй runtime механизм ради engineering checklist.
