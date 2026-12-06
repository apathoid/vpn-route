# vpn-route — architectural contract

This project was imported from an existing Python/Bash application using vopono. Preserve current contracts and inspect the actual source; do not rewrite the runtime without a concrete reason. Requirements come from the user's authorization, current subject documents in [docs](docs/README.md), and observed implementation state. Historical plans record evidence and decisions; they are not new execution authority.

## Invariants

1. **Backend-first.** First investigate native capabilities of vopono, WireGuard/AWG, sing-box, iproute2, nftables and dnsmasq. Use the smallest bridge; do not implement a VPN protocol, universal firewall or DNS engine when an existing mechanism suffices. Localize backend differences and do not remove native capabilities without a concrete technical or security reason.
2. **Profile-agnostic.** No special cases for profile names, VPN providers, groups, UIDs or host-specific paths. Profile identity is logical path plus directory; backend is determined by format/type. Keep schema boundaries explicit.
3. **Network environment isolation is a product responsibility.** Do not change the host's global VPN/default route to launch a command. Do not expand scope to filesystem/IPC sandboxing, OCI runtime or system management. Do not promise behavior outside verified network policy.
4. **Fail closed.** Never allow direct fallback or fallback through the wrong tunnel. Do not weaken guards, DNS policy, endpoint pinning or privilege drop for availability or passing tests. Report incompatible environments honestly.
5. **Explicit privileged authority.** Only explicitly authorized immutable helpers. Root independently validates inputs, ownership and lifecycle; user argv/environment is executed only after privilege drop. Do not expand sudo authority, use global !use_pty, or execute arbitrary shell hooks. Report inherited baseline risks.
6. **Native application semantics.** Direct controlling TTY, stdin/stdout/stderr, argv and exit status; no new PTY relay. Shared and isolated are explicit modes, not mandatory stages.
7. **Ownership/lifecycle.** Identify the owner of namespaces, tunnel backends, nftables rules, routes, PIDs, sockets, FIFOs, temporary files and DNS relays. Cleanup is idempotent and scoped; never flush the host firewall or stop unrelated processes/sessions. Distinguish connection status from attachment.
8. **Credentials outside source and store.** Real profiles remain external, mutable and private. Never publish raw diagnostic logs; fixtures are synthetic only.
9. **Honest readiness.** Setup readiness, transport handshake, application reachability and native routing/leak verification are distinct facts. Separate regression, package and native integration evidence. Never claim a mocked test is end-to-end.

## Engineering work

The runtime uses Python stdlib and Bash; Nix flake handles packaging/system integration. Before substantial changes, read [STATUS](docs/roadmap/STATUS.md), [active plan](docs/roadmap/IMPLEMENTATION_PLAN.md), [REASONING](.agents/REASONING.md), applicable [engineering instructions](.agents/engineering/README.md), [architecture](docs/ARCHITECTURE.md), [security](docs/SECURITY.md) and [acceptance matrix](tests/ACCEPTANCE_MATRIX.md). Establish owner, source of truth, lifetime, authority boundaries, user impact and verifiable criterion before changing code. Choose the simplest coherent solution. Do not create artificial workflows, registries or runtime layers just for symmetry with Role Orchestrator.

Preserve unrelated changes. Do not run real privileged network tests on an unapproved host. Such tests require an explicitly agreed environment, synthetic/test credentials and safe rollback. Run rootless fixtures with `bash scripts/check.sh`; Nix checks are separate. See [engineering entrypoints](scripts/README.md).

## Knowledge consolidation

- New/changed public contract: current subject document in docs; meaningful product change: CHANGELOG.md.
- Architecture decision and rejected alternatives: docs/DECISIONS.md or ADR.
- Executable contract: regressions and the single tests/ACCEPTANCE_MATRIX.md; do not replace native acceptance with mocks.
- Actual state, command/exit, version/commit/CI, next action and limitations: docs/roadmap/STATUS.md. Historical PASS is not evidence for a new HEAD.
- Transient traces and private logs: temporary environment, not Git. Consolidate durable knowledge without duplicating normative text.

Hidden reasoning is not required. Provide concise rationale, verifiable evidence, test results and material limitations. These are coding-agent instructions, not new runtime gates.
