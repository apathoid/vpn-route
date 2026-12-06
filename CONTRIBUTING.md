# Contributing

Start with [AGENTS](AGENTS.md), [product](docs/PRODUCT.md), [architecture](docs/ARCHITECTURE.md), [security](docs/SECURITY.md), [current status](docs/roadmap/STATUS.md) and applicable [.agents instructions](.agents/engineering/README.md). Current subject documents specify behavior; historical plans are evidence, not authorization.

## Stack and layout

Python stdlib and Bash are the runtime. Nix handles packaging and system integration. Prefer existing native backend mechanisms; do not introduce dependencies or abstractions for symmetry alone.

| Path | Responsibility |
|---|---|
| src/ | CLI, profile compilation, lifecycle and privileged/native integration |
| nix/, flake.nix | Immutable packaging and opt-in NixOS module |
| completions/ | Bash/Zsh completion |
| tests/, examples/ | Rootless regressions, native schema fixtures and synthetic templates |
| scripts/ | Engineering entrypoints and optional diagnostic benchmark |
| docs/, .agents/ | Current contracts, evidence/history and contributor guidance |
| .github/workflows/ | Independent static, regression and distribution checks |

## Development

Use Linux with Python 3, Bash, Git, coreutils, curl, OpenSSL and PTY support, or the Nix devShell.

```bash
nix develop
bash scripts/check-static.sh
bash scripts/check-regression.sh
bash scripts/check.sh
nix flake check --no-update-lock-file --print-build-logs
```

See [scripts](scripts/README.md) and [Nix/CI](docs/NIX_AND_CI.md) for exact check scope. Keep the lock intact unless an update is authorized. CI separates static checks, rootless regression and Nix distribution; native tests are not ordinary CI jobs.

## Change and evidence policy

Preserve unrelated changes, backend-first and profile-agnostic behavior, explicit authority, fail-closed guards and application semantics. Do not alter host networking, profiles or privileges without authorization. Add regression coverage for contract changes; update the relevant subject document, single [acceptance matrix](tests/ACCEPTANCE_MATRIX.md), material decisions and changelog. Record actual tested revision, commands/results and limitations in STATUS. Separate native schema/package evidence from actual integration evidence.

Real privileged tests require a separately agreed test VM/host, test credentials, controlled firewall and safe rollback. See [native acceptance](docs/roadmap/NATIVE_ACCEPTANCE.md). Never commit private keys, provider credentials, personal network traces or host-specific profiles. Do not publish raw diagnostic logs. All fixtures must be synthetic.

The repository retains its original [GNU GPL v3 license](LICENSE). Do not alter the license or claim extra rights without the owner's decision.
