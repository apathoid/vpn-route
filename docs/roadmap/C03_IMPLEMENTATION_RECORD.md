# C03 implementation record

Engineering evidence, not a normative product specification. See the [approved plan](C03_REPOSITORY_ORGANIZATION_AND_CI_ARCHITECTURE.md).

## Baseline inventory and preservation

- Implementation baseline `b1bcec560ca71a3e0366331c7f3c06c106dea44f`; planning HEAD `b30837ce3b0940e840f7d8f6cec04f3a46e520e5` is its direct child.
- Git trees compared before implementation: all 54 protected non-Markdown blobs under src, completions, nix, examples, tests, plus LICENSE and flake.lock are identical. The archived STATUS blob `e8faff7b008c91cbe140e53126ccfffd8569fc33` matches the baseline STATUS exactly.
- [Baseline CI 47640248300](https://github.com/apathoid/vpn-route/actions/runs/47640248300): success, ordinary regression job 146052755374 and Nix job 146052755128. Parsed verbose ordinary job: 270 distinct test IDs; Nix log: 270 distinct test IDs by the same pattern; sets identical. Logs retain the original inventory.
- Baseline Markdown inventory: README, AGENTS, CONTRIBUTING, CHANGELOG; seven .agents guides; nine subject documents (ARCHITECTURE, CLI, CONFIGURATION, DECISIONS, DIAGNOSTICS, NIX_AND_CI, PRODUCT, SECURITY, SUBSCRIPTIONS); roadmap active plan, STATUS, C02 plan and archived STATUS; AWG example README; sole product acceptance matrix. Planning commit adds the C03 plan. Current subjects and matrix retain their paths; historical C02 plan and STATUS archive remain intact. Previous active plan is linked at immutable baseline.
- Reference: [RO C29 implementation record](https://github.com/apathoid/role-orchestrator/blob/d9b745e04f3eafbfb519e22fd27176b9f129b971/docs/roadmap/C29_IMPLEMENTATION_RECORD.md). Three categories here, not RO's five; no additional resource/comparative gates.

## Check mapping

| Baseline property | C03 destination |
|---|---|
| Ordinary Python 3.12 unittest discovery | Regression |
| Python AST, JSON samples, Bash syntax | Static and Nix source-only regression preflight |
| Full local aggregate | scripts/check.sh |
| Five Nix checks (package, regression, module, proxySchema, smoke) | Distribution |
| Explicit public package build, app help, lock integrity | Distribution |
| Opt-in benchmark | scripts/benchmark-subscriptions.py |

Action pins resolved from upstream v4/v5/v31 tags on 2026-12-06 (checkout 11d5960a, setup-python a26af69b, install-nix-action 3dc140bf; annotated v31 tag dereferenced). Same action families and Python version, read-only permissions, no persisted credentials, 30 min bounds and no path filters. Local Git checkout/Nix unavailable in the execution environment (DNS to github.com unavailable); verification will require actual runner evidence. Branch protection read returned HTTP 403; ruleset listing returned empty. Old contexts CI / regression and CI / nix; proposed new contexts Static checks / static, Regression / regression, Distribution / nix-distribution. Maintainer must inspect required check configuration and migrate contexts if applicable before merge. No settings changed.

## Implementation state

Engineering entrypoints and CI reorganization in progress. Benchmark state version corrected to use the current constant; this is an engineering-script fix only. New validators and candidate CI have not yet been verified. Documentation consolidation, full acceptance mapping, timing comparison and independent review remain open; no native acceptance claim. See [STATUS](STATUS.md).

## Intermediate CI failure and correction

Initial split `41f46d0a11b22912168390446ca5d28d32b81e10`: [static](https://github.com/apathoid/vpn-route/actions/runs/47642169999) PASS, [regression](https://github.com/apathoid/vpn-route/actions/runs/47642169919) and [distribution](https://github.com/apathoid/vpn-route/actions/runs/47642169942) FAIL. Same failure at public-doc checkpoint `0f58a7dfbd81148adbf943cd58fbbda435831544`: [regression](https://github.com/apathoid/vpn-route/actions/runs/47642512866), [distribution](https://github.com/apathoid/vpn-route/actions/runs/47642512836); static PASS. Both environments discover 270 tests but the real multiprocessing spawn fixture fails because the newly introduced Python stdin launcher cannot be reimported as a file. Corrected by moving the runner to scripts/run-regression.py with a __main__ guard, retaining empty-suite rejection. No changes to product tests. Lock integrity step ran and passed despite distribution failure. Candidate results still required.
