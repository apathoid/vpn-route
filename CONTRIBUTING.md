# Разработка

Начните с [AGENTS](AGENTS.md), [PRODUCT](docs/PRODUCT.md), [ARCHITECTURE](docs/ARCHITECTURE.md), [SECURITY](docs/SECURITY.md) и [STATUS](docs/roadmap/STATUS.md). Инженерные инструкции — в `.agents/`. Документы описывают текущее поведение, план — только ещё не выполненные обязательства. Не вносите несогласованные изменения в рабочие профили, глобальную сеть или привилегии.

```bash
nix develop
bash scripts/check.sh
nix flake check --no-update-lock-file --print-build-logs
```

Python stdlib и Bash — текущий runtime. Nix — packaging/system integration. Не вводить новые зависимости или абстракции только ради симметрии; локализовать native backend differences. При изменении контракта добавить регрессию, обновить предметный документ, acceptance matrix и существенные решения. Для native проверок используйте отдельную VM/машину, тестовые credentials и контролируемый firewall; не запускать их автоматически на CI или чужом хосте. См. [NIX_AND_CI](docs/NIX_AND_CI.md).

Новый вклад не должен содержать private keys, provider credentials, личные network traces или host-specific profiles. В исходном GitHub-репозитории уже был [LICENSE](LICENSE) (GNU GPL v3); он сохранён без изменения. Не изменять условия лицензирования и не приписывать дополнительные права без решения владельца.
