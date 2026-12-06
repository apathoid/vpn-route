# Active implementation plan

## C04 — Check Dashboard, Persistent Results & CLI Presentation (IMPLEMENTATION CANDIDATE — NOT ACCEPTED)

- Branch: `feature/check-dashboard`
- Implementation baseline: `2516cf54e96e4dccbaa4d8e0e700398acd165f81` (C03 merged in PR #2).
- Scope: C04.0–C04.13; delivery acceptance C04-E01–C04-E40.
- Authorized detailed plan and mandatory visual references: [C04](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md).
- Current state: [STATUS](STATUS.md). Sole product matrix: [acceptance](../../tests/ACCEPTANCE_MATRIX.md).

Implement only the agreed C04 scope: check dashboard/plain/verbose, optional --no-save, per-profile last check storage, atomic reset and incremental commits, exact snapshot freshness, grouped list/filter/summary with legacy TSV. Preserve backend-first, profile-agnostic, native TTY/exit and network/security invariants. Follow the existing C03 engineering/CI architecture. No merge or native privileged testing authorized by this plan.

## C04R.1 — Check Correctness, Cancellation & Presentation Refinement (REVIEW REMEDIATION CANDIDATE)

- Remediation baseline: `15afaf964fb68f932801ee2d2b2103cb221384f2`.
- Authorized review scope C04R.1.0–C04R.1.11, C04R1-E01–E26; original C04-E01–E40 remain applicable.
- Local changes only: shared cancellation/kind binding, diagnostic compatibility, plain list and freshness/type context, visual refinements, SQLite read semantics and crash fixtures, lifecycle/snapshot/visual/performance evidence, subject docs and existing CI.
- Review status, exact tested revisions and gaps: [STATUS](STATUS.md). No acceptance or merge implied.

## C04R.2 — CLI Edge Cases & Final Robustness (REMEDIATION CANDIDATE)

- Remediation baseline: `04d5196320f19eceba8d5bf5c29656a3ee5df911`, 303 baseline regression IDs.
- Scope C04R.2.0–C04R.2.8; C04R2-E01–E20 supplement C04 and C04R.1 criteria.
- Address explicit URL parsing; per-profile discovery fault isolation and expected composite parse errors; strict ASCII and full group paths; small final persistence status; isolated registry ownership; actual visual evidence and comparison benchmark. No new runtime backend, network behavior, scheduler, workflow or privileged authority.
- Implementation candidate; repeat independent review and native obligations remain separate. Exact evidence: [STATUS](STATUS.md).

## C04R.3 — CLI Ergonomics & Unified Dashboard (UX REMEDIATION CANDIDATE)

- Implementation baseline: `836a1c8dc58eca18a56eed889bbd9186c250b1d4` (325 regression IDs).
- Scope C04R.3.0–C04R.3.8, acceptance C04R3-E01–E26. Supplement the original C04/C04R.1/C04R.2 criteria; the agreed R3 visual refinements supersede the corresponding earlier visual-only assertions.
- Add native short aliases, help/completion, preserve application argv; use a shared adaptive Rich container (160 cells including padding), left-aligned counters, unified running/completed/interrupted dashboard with bounded recent outcomes and concise ICMP labels. Authoritative public contracts: [CLI](../CLI.md) and [diagnostics](../DIAGNOSTICS.md).
- No changes to SQLite, snapshots/freshness, cancellation, native lifecycle, privileged authority or machine-readable formats. Extend existing rootless/PTY/rendering and performance evidence only. Independent review, exact revision evidence and native obligations: [STATUS](STATUS.md).

## C04R.4 — Final Correctness & Presentation Refinement (REMEDIATION CANDIDATE)

- Remediation baseline: `e654d29d27cdd421dd1c8a52020f72a7e4e00aec` (340 regression IDs).
- Scope C04R.4.0–C04R.4.6, criteria C04R4-E01–E18 supplement prior C04 criteria. Fix composite compiler input boundaries, restore compact group headers, separate TTY geometry from Live compatibility, abbreviate long previews by suffix, align own warnings and use one geometry snapshot per frame.
- Local compiler/validator input checks and Rich rendering only; preserve SQLite, snapshot binding, cancellation, native runtime, privilege, short CLI aliases, machine output and existing CI. Public behavior in [CLI](../CLI.md) and [diagnostics](../DIAGNOSTICS.md); exact implementation and verification in [STATUS](STATUS.md).

## Previous work

C03 merged in [PR #2](https://github.com/apathoid/vpn-route/pull/2). Its plan and remediations are historical: [C03](C03_REPOSITORY_ORGANIZATION_AND_CI_ARCHITECTURE.md), [implementation record](C03_IMPLEMENTATION_RECORD.md), [previous active plan at merge](https://github.com/apathoid/vpn-route/blob/2516cf54e96e4dccbaa4d8e0e700398acd165f81/docs/roadmap/IMPLEMENTATION_PLAN.md). C02 [plan](C02_PROXY_SUBSCRIPTION_MANAGEMENT.md) and prior evidence remain historical, not execution authority.

## Deferred work

Native backend/route/DNS/TTY/cleanup and subscription/REALITY acceptance, independent privileged boundary audit, coexistence with global VPN/NetworkManager, runtime decomposition, additional architectures/protocols and release policy remain separate. Preserve obligations in [native acceptance](NATIVE_ACCEPTANCE.md), [history](HISTORY.md) and product matrix.
