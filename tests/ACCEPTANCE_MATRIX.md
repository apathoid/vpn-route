# Матрица приёмки

Rootless regression подтверждает только наблюдаемые свойства кода/fixture. Native проверки выполнять в согласованной VM/на тестовой машине; для каждого записывать backend version, commands, expected/observed, exit и cleanup. Не использовать реальные credentials в CI.

| ID | Контракт | Проверка |
|---|---|---|
| A01 | Discovery: вложенные профили, дубликаты, slash/space, profile kind, no provider-specific behavior | `test_cli`, `test_nested_profiles`, `test_amneziawg` |
| A02 | Endpoint pin, приватные runtime files, argv/env and no shell interpolation | `test_cli`, `test_amneziawg`, `test_session_tty` |
| A03 | Shared attachment lifecycle, idle timer, EOF, no control/status counted, stop active refused | `test_shared`, `test_status`, `test_session` |
| A04 | Isolated registration/status, cleanup intent, TTY/FIFO fixture | `test_status`, `test_session`, `test_session_tty` |
| A05 | Composite two connections, allowed union, endpoint collisions, manifest binding | `test_composite*`, `test_composite_manifest_binding` |
| A06 | Composite DNS/DoH, resolver symlink, route constraints, no plaintext fallback | `test_composite_doh`, `test_composite_dnsmasq_options`, `test_nss_dns_regression` |
| A07 | `check` URL/timeout/ICMP/groups/color/exit, help and completion | `test_check`, `test_completion`, `test_nested_profiles` |
| A08 | Locked Nix package/app/module and installed completion/help | `nix flake check --no-update-lock-file`; module evaluation check; actual system activation separate |
| A09 | Each standalone WG, AWG, supported sing-box protocol: actual tunnel/HTTPS/DNS/TTY, ordinary UID/no capabilities | Native test: isolated run and shared attach, real target URLs, inspect IDs/caps and route, exit status |
| A10 | Composite WG/AWG/proxy in both roles; split+default target routes and DNS, DoH valid/failed TLS | Native test: two distinct test endpoints, actual route and egress evidence; route selection on failure |
| A11 | Fail closed after transport failure; no IPv6/direct fallback; host scoped firewall/cleanup after stop, failure, daemon crash/reload | Native test VM with controlled failure injection, independent observer and before/after state |
| A12 | Real TTY, shell job control, GUI using intended network process; shared expiry and isolated cleanup | Native NixOS smoke; verify controlling terminal, process namespace, socket attachments and teardown |
| A13 | No private profile data in repository/store; installation requires explicit authorization | Review source tree, module/sudo package, check store inputs, synthetic fixtures only |
| A14 | Privileged input validation and no unauthorized host effects (including malformed/mutated files, symlinks, TOCTOU and config extensions) | Independent security review and native negative tests in VM; no real user data |

Observed statuses and missing checks: [STATUS](../docs/roadmap/STATUS.md).
