# C03 — Repository Organization & CI Architecture

## 1. Authorization, baseline and objective

Approved by the repository owner on 2026-12-06. Implement on `feature/repository-organization`, from immutable implementation baseline `b1bcec560ca71a3e0366331c7f3c06c106dea44f` (merge PR #1, C02). The planning commit is the branch tip containing this document; identify its exact SHA from Git, not a self-referential field. Reference: [RO C29 plan](https://github.com/apathoid/role-orchestrator/blob/d9b745e04f3eafbfb519e22fd27176b9f129b971/docs/roadmap/C29_REPOSITORY_ORGANIZATION_AND_CI_ARCHITECTURE.md) and [implementation record](https://github.com/apathoid/role-orchestrator/blob/d9b745e04f3eafbfb519e22fd27176b9f129b971/docs/roadmap/C29_IMPLEMENTATION_RECORD.md). Adapt the organization, not the RO runtime or engineering scale.

Deliver a presentable English product entrypoint, maintainable current documentation, compact operational status, navigable history, independent local checks and three useful CI categories. No product behavior change. Preserve all prior obligations and evidence.

Baseline [CI 47640248300](https://github.com/apathoid/vpn-route/actions/runs/47640248300) SUCCESS on the exact merge SHA. [Regression job](https://github.com/apathoid/vpn-route/actions/runs/47640248300/job/146052755374): 270 tests, OK (32.568 s test execution). [Nix job](https://github.com/apathoid/vpn-route/actions/runs/47640248300/job/146052755128): 270 tests, OK (41.699 s), actual patched sing-box 1.14.4 schema, startup event and 454 URI workload, module/package/smoke/build/app/lock checks successful. These are engineering evidence, not native VPN acceptance.

## 2. Scope boundaries

- Preserve byte-for-byte `src/`, `completions/`, `nix/module.nix`, `nix/package.nix`, `nix/sing-box.nix`, `nix/patches/`, `flake.lock`, LICENSE, executable product tests and synthetic configuration fixtures. Changes to `flake.nix` are restricted to check/devShell wiring, with no change to package/app/module outputs, runtime dependencies or supported systems. Documentation in examples may be translated; example data must remain unchanged.
- Do not change CLI, configuration/state format, profile identity, lifecycle, diagnostics, subscription protocols, privilege rules, DNS, route/guard behavior or backend compatibility. Do not repair unrelated runtime defects. Record discoveries and seek a separate scope if necessary.
- Preserve backend-first, profile-agnostic, fail-closed, explicit privileged authority, namespace ownership, native TTY and secret boundaries. No new runtime or test framework dependencies, no new scheduler, no generic adapter layer, no benchmark gates or automatic privileged network tests.
- Product acceptance A01–A30 and C02 remediation R01–R59 remain intact, including native obligations. C03-E criteria below are separate engineering acceptance, not another product matrix.
- Do not merge to master or change GitHub repository settings. Report required-check migration if applicable. Work in the designated branch; use normal commits, no force push. Keep historical artifacts in their original language and preserve exact bytes when archiving.

## 3. C03.0 — Inventory and baseline preservation

Before restructuring, read AGENTS, applicable .agents instructions, all current subject documents, C02 plan, acceptance matrix, historical status and actual sources/test scripts. Inspect working tree and baseline diff. Inventory every Markdown file (including examples and .agents), current vs historical role, links/anchors, acceptance IDs, public commands, and factual assertions against current code. Record a compact mapping in `docs/roadmap/C03_IMPLEMENTATION_RECORD.md` (evidence only). Identify inconsistencies without inventing requirements; where contract and implementation disagree, report explicitly, do not silently rewrite the contract to match a bug.

Inventory all test IDs by unittest discovery, test files/fixtures, existing script commands, Nix checks, CI jobs, prerequisites and failure semantics. Baseline 270 tests; count alone is insufficient: compare discovered IDs and preserve test source/fixtures. Inspect any tests/scripts that refer to documentation paths, anchors, headings or language. Record any necessary adjustment to engineering-only assertions and why it preserves the same property; do not weaken product tests. The baseline C02 STATUS is already archived byte-for-byte by the planning commit; previous active plan is linked at immutable baseline. Verify its blob identity and record the mapping.

## 4. C03.1 — Public documentation

Rewrite root README in English, with a concise value proposition (e.g. Run individual applications through a VPN without rerouting your entire system), three workflow badges, core features, a conceptual Mermaid diagram, installation/quick start, maturity and documentation links, contributing and license. Explain Linux network namespaces, shared/isolated and composite routes, native tools, manually managed subscriptions and supported protocols without implying all combinations are verified. No claim that application/filesystem/IPC sandboxing or fail-closed behavior has been independently proven. Keep NixOS/firewall/daemon/sudo caveat and external secret storage visible. Package alone is not configured native integration. Use only synthetic example names/URLs; do not teach credentials on command lines.

Create `docs/README.md` as a navigational index for user guides, current normative subject docs, and engineering/roadmap materials. Distinguish usage guidance from normative requirements and historical evidence.

Create `docs/GETTING_STARTED.md`: requirements and supported platform, flake input and NixOS module example with explicit authorized user/profileDir, safe daemon/firewall prerequisites, migration from existing module and session shutdown before switch, use of system package matching privileged command store path, sample profiles external to store, optional subscription via hidden prompt or stdin, list/check/run/status/stop and pointers to diagnostics. Preserve existing limitations and warnings; no blind firewall modifications. Explain package help/build vs native readiness.

Create `docs/CAPABILITIES.md`: implemented capabilities, backend and configuration constraints, rootless fixture / actual packaged native schema / installed package / actual native tunnel evidence separated. Include manual subscription scope, supported source formats/protocols, composite experimental restrictions, IPv4, shared/isolated, DNS/DoH, direct TTY, readiness vs reachability, and real native verification obligations. Link to exact current STATUS and matrix rather than maintaining a second status database. Do not invent support.

## 5. C03.2 — English current subject specification

Translate and consolidate every current Markdown document in docs/, including PRODUCT, ARCHITECTURE, CONFIGURATION, CLI, SUBSCRIPTIONS, SECURITY, DIAGNOSTICS, DECISIONS, NIX_AND_CI, and current documentation in examples. Keep subject paths stable. Use precise English and consistent terminology, preserve obligations, examples, defaults, command/flag names, restrictions, decisions, exceptions, error handling, and cross-links. Translate current CHANGELOG headings/text as needed; retain historical entries and provenance, do not rewrite historical outcomes.

Consolidate dated C02/C02R appendices into their natural subject sections so readers do not reconstruct current behavior from review history. Preserve historical decisions and evidence through archive/index or immutable commit links; do not treat superseded behavior as current. In particular:
- SUBSCRIPTIONS: command syntax and hidden/stdin URL input, source formats, supported and known unsupported/unknown schemes, protocol/transport restrictions, TLS/uTLS/REALITY, SpiderX and pqv handling, name/identity and endpoint-aware v2 semantics, state privacy and v1 migration/downgrade limits, atomic publication/LKG, concurrent writers/readers, credential-safe diagnostics, snapshot/shared/isolated/composite semantics, removal and captured group catalog, no scheduler. Check exact implementation and C02 R24–R59; do not infer general format support.
- CLI / CONFIGURATION: current discovery, group/name resolution, manual vs managed profiles, reserved command escape, check timing/diagnostics and exit semantics, stop acknowledgment vs teardown, composite supported pairs and payload network/DNS/DoH rules. Keep examples executable in their intended context.
- SECURITY / ARCHITECTURE: privilege and independent validation/use-binding, explicit authority, guard/endpoint pinning, DNS/failure semantics, owner/lifecycle/cleanup, bounded diagnostics, subscription secret boundaries. Do not broaden privilege or claim a security audit was completed.
- NIX_AND_CI: exact pinned flake outputs and five checks, x86_64-linux scope, module/store/daemon/firewall prerequisites, sing-box selection and exact backport behavior for locked 1.14.4 vs newer versions (and rejection of older ones), alternative nixpkgs.follows evaluation vs actual build/handshake, developer commands and revised CI. Keep opt-in benchmark separate.
- DIAGNOSTICS: distinguish observed failure from inferred cause, safe diagnostic outputs, readiness/transport/application reachability/egress, startup and teardown stage timings, native procedure links; never use historical measurements as guarantees.
- DECISIONS: preserve existing decision IDs, alternatives and rationale. Record C03 organizational decisions only if useful; do not create new product design requirements.

Translate `tests/ACCEPTANCE_MATRIX.md` without changing A01–A30 requirements, evidence mappings or R-specific coverage. Preserve R01–R59 in existing historical plans/evidence and relevant current contracts; do not artificially add R IDs to unrelated current docs. Resolve links to moved headings (preserve explicit compatibility anchors where needed); do not translate code identifiers. Validate new public links, including relative links in archived documents when possible, and distinguish legacy broken links rather than rewriting the exact archive.

## 6. C03.3 — Developer and agent guidance

Rewrite CONTRIBUTING as an enduring English guide: stack (Python stdlib, Bash, Nix), checkout layout, development prerequisites, local entrypoints, CI categories, change/test/documentation/decision/evidence policy, native test safety, secrets and license. Avoid current test counts and phase-specific status in this document.

Translate AGENTS preserving all nine baseline invariants and meaning; distinguish user authorization/current subject contracts from historical plans. Remove duplication only if the authoritative content remains linked and discoverable. Keep backend-first and isolation specific to vpn-route, not RO's no-isolation rule. Translate all existing .agents Markdown and add `.agents/engineering/README.md` describing when each current instruction applies. No new mandatory review/checkpoint ceremony, runtime enforcement or new instruction hierarchy.

## 7. C03.4 — Roadmap, history and native acceptance

Target: docs/roadmap/README.md, STATUS.md, STATUS_HISTORY.md, IMPLEMENTATION_PLAN.md, NATIVE_ACCEPTANCE.md, HISTORY.md, existing C02 plan, this C03 plan, compact C03_IMPLEMENTATION_RECORD.md. STATUS_HISTORY.md is the unchanged baseline STATUS blob e8faff7b008c91cbe140e53126ccfffd8569fc33; do not alter it to make link validation green. The old active plan is retained via immutable baseline link; keep its still-open work visible as backlog, not new authorization.

Maintain a compact English STATUS with implementation state, exact tested revisions and linked results, open obligations, next agreed action, and limitations; no repetitive per-commit chronicles. This plan is the one authorized active plan until review/acceptance; do not prematurely mark it complete. HISTORY indexes C01, C02 and C03 evidence and prior active plan, including failed checkpoints. Preserve actual measurements and distinctions from user-reported data. No inference of readiness from merge alone.

Create NATIVE_ACCEPTANCE with procedures and current evidence pointers for actual standalone WG/AWG/sing-box (including real REALITY subscription), shared/isolated/composite in both roles, DNS/DoH, route/egress/leak/failure, TTY and GUI, cleanup and privileged boundary, mapped to A09–A14/A25–A27/A30 as applicable. Preserve partial/unverified obligations and specific AWG timing/cleanup questions. No new criteria or duplicate matrix. Native execution requires separately authorized disposable VM/host, controlled endpoints/firewall, synthetic/test credentials and rollback. Do not run these tests in ordinary CI.

## 8. C03.5 — Local engineering entrypoints

Create scripts/README.md with clear requirements, exact commands, outputs and scope. Split scripts/check.sh into:
- `bash scripts/check-static.sh`: Python AST (src, tests, scripts), existing Bash syntax (src, scripts, Bash completion), JSON examples and fixtures (including .json.sample). Add small stdlib-only local Markdown link/anchor and acceptance-reference checks. Cover current tracked Markdown, relative paths and fragments, GitHub heading slugging including duplicates/explicit anchors, ignore fenced examples and external links; document known limits and explicit historical exceptions. Check A01–A30 unique matrix IDs and valid references/mapped test files where mechanically meaningful. Don't make a brittle Markdown parser or assert prose mentions every R ID. Add small synthetic positive/negative fixtures for any new nontrivial validator; missing required inputs, broken links and zero tests must fail. Preserve baseline syntax checks in the Nix regression derivation via an explicit source-only mode/entrypoint or equivalent; no new docs dependency inside that derivation.
- `bash scripts/check-regression.sh`: full unittest discovery, rootless, from repo root independent of invoking directory, same interpreter semantics, PYTHONDONTWRITEBYTECODE, visible exact failure output and nonzero on errors/failures/empty suite. Retain all baseline test IDs; no skipped tests introduced to accommodate runner differences. Use simple discovery/test runner, not a second framework.
- `bash scripts/check.sh`: full local static + regression aggregate, fail-fast acceptable, both required for success; preserve invocation and exit semantics. No Nix/sudo/network credentials required.

Check developer and CI prerequisites against actual tests (Python, Bash, curl, openssl, coreutils, PTY Linux tools as applicable). Align devShell and Nix test inputs only where evidence requires. No product dependency or lock updates. Keep ShellCheck enforced by writeShellApplication with existing narrow exception, no suppression creep. Static standalone checks may add source coverage but must not duplicate costly Nix build.

## 9. C03.6 — CI architecture and distribution

Replace ci.yml with exactly three independent required workflows (one job each initially), same push/pull_request/manual dispatch coverage, no dependency graph between workflows:
| Workflow | Job (stable proposed ID) | Required behavior |
|---|---|---|
| static.yml / Static checks | static | check-static.sh on ordinary Linux runner |
| regression.yml / Regression | regression | check-regression.sh on ordinary Linux runner |
| distribution.yml / Distribution | nix-distribution | locked Nix flake checks, public package build and app help, lock integrity |

Keep original Python 3.12 ordinary runner unless actual incompatibility requires an explicit documented change. Use pinned action commit SHAs verified against upstream tags; read-only contents permission, checkout persist-credentials false, workflow+ref scoped concurrency cancel-in-progress, workflow_dispatch, bounded job timeout appropriate to observed cold build time (30 min starting point; justify deviations). No path filters that leave required checks pending, no continue-on-error, no duplicate orchestrating workflow, no full-history checkout absent actual need. Ensure PR/fork operation requires no secrets. Do not switch Nix installer or add caches merely for symmetry. Verify actual available tool versions.

Distribution must run `nix flake check --no-update-lock-file --print-build-logs` and preserve package, regression, module, proxySchema, smoke. Preserve explicit `nix build --no-update-lock-file .#vpn-route`, `nix run --no-update-lock-file .#vpn-route -- --help` and lock comparison even after failure (always, checkout successful). Preserve module assertions including scoped !use_pty, immutable helper match and daemon, all smoke subscription and completion/no-state assertions, exact sing-box backend selection and existing offline native schema workload. Do not confuse schema/startup fixture with handshake. Keep full Nix regression (distinct environment) and original static source checks; documentation validation need not run inside Nix. Avoid moving fixture paths. No change to native backend version or patch, module permissions or product packaging. If cold performance is poor, document before proposing extra jobs/caching. Preserve all mandatory properties and failure behavior.

Update badges and docs to exact workflow filenames/names. Inspect branch protection/rulesets if authorized; previous branch-protection read returned 403. Record old/new required check contexts, migration instructions for maintainer, and unverified settings; do not edit repository settings, add temporary bypass checks, or claim configured protection. No master merge until required-check transition is resolved by owner if applicable.

## 10. C03.7 — Benchmark

Retain scripts/benchmark-subscriptions.py as opt-in diagnostic, with existing invocation against package-selected real sing-box. Document prerequisites (including Nix build and actual path), synthetic workload, measured metrics, no remote VPN/real credentials, no threshold and limits. Inspect whether existing benchmark still runs with current state version; if defective, report separately, permit only minimal engineering-script fix preserving measured properties, no runtime changes. Preserve all large synthetic workload assertions in tests/native_proxy_schema.py (including 454 URI, 421 supported/33 unsupported, unchanged mapping on update, native batches), not substitute benchmark for them. No Comparative/Resource workflows in C03.

## 11. C03.8 — Verification, evidence and handoff

Suggested checkpoints: inventory; documentation/semantic preservation; scripts/CI; full verification. These are engineering checkpoints, not a new mandatory runtime/agent pipeline. At final candidate:
- Compare baseline diff; prove protected files byte-identical (including license and lock); inventory moved Markdown/anchors, historical blob equality, product acceptance/decisions and unchanged test IDs/fixtures. Review all current docs against baseline contracts and actual source, including C02 amendments; list uncertain discrepancies instead of hiding them.
- Execute local check-static, check-regression, aggregate and Nix checks where environment permits; actual GitHub runner evidence is acceptable where local Nix unavailable, identify limitation. Run negative cases of new validators and empty discovery failure. Confirm all 270 baseline tests still run in ordinary and Nix environment, plus new engineering checks if any; prove no baseline skips/omissions. Full actual packaged schema, package/module/smoke and app help on exact candidate.
- Obtain successful Static checks, Regression and Distribution on the same candidate SHA, record exact run/job IDs, conclusions and counts. Check every mandatory job/step (no skip or allowed failure); record failing attempts too. Run CI for any later candidate change; if a final evidence-only documentation commit follows verified candidate, state its distinct SHA and scope, obtain CI for final HEAD when possible, never imply transferred PASS. Do not create infinite self-referential status commits.
- Compare baseline and split CI using Actions timestamps: first category completion, full feedback wall time from run creation to last completion, summed actual job duration, queue/setup overhead if available. Record cache/runner variation, no performance guarantee or threshold; use actual comparable events and label unavailable data.
- Maintain implementation record, concise STATUS and meaningful CHANGELOG entry (engineering-only), link evidence. Provide review handoff listing changes, exact baseline/planning/final candidate, tests/CI, protected file comparison, semantic preservation evidence, native UNVERIFIED/partial obligations, branch protection migration, unresolved issues and next action. Independent review is not executor self-review. Stop before master merge; owner/reviewer decides acceptance.

## 12. C03 engineering acceptance

| ID | Criterion |
|---|---|
| C03-E01 | Exact baseline and inventory of docs/contracts/checks/test IDs recorded with preservation mapping. |
| C03-E02 | Presentable English README with diagram, correct quick start, badges and honest boundaries. |
| C03-E03 | docs index, GETTING_STARTED and CAPABILITIES complete, navigable and accurate. |
| C03-E04 | Current product, engineering and example documentation English; original historical evidence retained. |
| C03-E05 | Public contracts and all nine architectural invariants semantically preserved, no silent drift. |
| C03-E06 | Current subject documentation integrates C02 and R corrections rather than superseded appendices. |
| C03-E07 | Enduring CONTRIBUTING and AGENTS, clear authority and verification policy. |
| C03-E08 | Existing .agents instructions translated, indexed, no gratuitous process expansion. |
| C03-E09 | Compact current STATUS/active plan separated from history. |
| C03-E10 | Exact historical STATUS blob and previous plan/evidence accessible; history indexed, no evidence loss. |
| C03-E11 | Native acceptance procedures and open obligations mapped to sole product matrix. |
| C03-E12 | A01–A30 and R01–R59 obligations and mappings preserved. |
| C03-E13 | Static/regression entrypoints independent; new validators fail correctly and coverage retained. |
| C03-E14 | Aggregate check.sh remains full rootless local check with correct exit status. |
| C03-E15 | Three independent CI workflows with stable identities, secure pinned setup and triggers. |
| C03-E16 | Every baseline test ID, mandatory check and failure semantic preserved, no new skips; equivalence shown. |
| C03-E17 | All five Nix checks, explicit package/app smoke, lock verification retained and PASS. |
| C03-E18 | Opt-in benchmark documented and available; mandatory native large-feed checks retained. |
| C03-E19 | All three mandatory workflows successful on one exact candidate SHA; actual evidence and cost/time comparison or explicit unavailable measurements. |
| C03-E20 | Protected product/runtime, privilege, dependency lock, examples/fixtures and license unchanged. |
| C03-E21 | Current documentation links/anchors/acceptance references validated; historical exceptions explicit. |
| C03-E22 | Native readiness not inferred from CI; unresolved obligations, protection migration and review limits reported. |

This plan authorizes repository/engineering organization only. Do not treat open native work, known defects or historical alternatives as permission to extend C03.
