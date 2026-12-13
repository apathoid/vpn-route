# Engineering entrypoints

Run these commands from a checkout (the Bash entrypoints locate the repository
independently of the caller's working directory). Use Linux, Python 3, Bash,
Git, coreutils, curl, OpenSSL and Linux PTY support; `nix develop` provides
the development tools. CI uses Python 3.12 for the ordinary Linux checks.

| Command | Scope |
|---|---|
| `bash scripts/check-static.sh` | Python AST, Bash syntax, JSON examples/fixtures, current tracked Markdown links and acceptance references, validator and empty-discovery fixtures |
| `bash scripts/check-regression.sh` | All product unittest discovery, verbose test IDs and failures; empty discovery fails |
| `bash scripts/check.sh` | Both local categories, fail-fast, no privileges or real VPN credentials |
| `bash scripts/check-static.sh --source-only` | Syntax and JSON only; for the Nix regression derivation without the Git checkout or docs |
| `nix flake check --no-update-lock-file --print-build-logs` | Five locked Nix checks, including independent regression and native sing-box schema |
| `nix build --no-update-lock-file .#vpn-route` | Public package |
| `nix run --no-update-lock-file .#vpn-route -- --help` | Public app entrypoint |

The Markdown checker is deliberately small: repository-relative inline links,
reference definitions, ATX heading fragments (including Unicode and duplicate
slugs), simple HTML anchor elements with actual id/name attributes, and
A01–A30 matrix rows/references and test file mappings. Fenced examples and HTML comments are excluded from all prose checks, including
matrix rows, mappings, headings, links and acceptance references. Visible text
outside comments and supported single-line inline code are retained. Inline code does
not declare HTML anchors; its text still contributes to heading slugs.
This is not a full CommonMark/GFM renderer: multiline inline code, undefined
reference labels, complex nested link syntax, arbitrary HTML/rendering and
external URLs are not exhaustively checked. Historical source links are not
checked by this validator. Stage new documentation before running
the tracked-file check. Historical source exceptions are the exact archived
STATUS and C02 plan; their original links and wording are evidence, not current
contracts. See [roadmap status](../docs/roadmap/STATUS.md).

## Optional native VM tests

See [disposable native guest](../nix/tests/README.md) for the opt-in C06
native test and interactive NixOS VM. Ordinary checks remain rootless.

## Optional subscription benchmark

```bash
nix build --no-update-lock-file .#vpn-route
VPN_ROUTE_SINGBOX_BIN="$(nix eval --raw .#packages.x86_64-linux.vpn-route.singBox.outPath)/bin/sing-box" python3 scripts/benchmark-subscriptions.py
```

This offline diagnostic uses synthetic URI feeds (20, 100, 500, 1000 and a
five-by-200 catalog), temporary private state, and the actual package-selected
sing-box for schema validation. It measures conversion, identity allocation,
native validation time/process count/status, publication, discovery,
completion and peak self/child RSS. Synthetic publication is measured
independently even if schema validation fails; it is not production sync.
No remote endpoints, DNS, sudo or real credentials. It is not a CI gate and
has no performance threshold. The mandatory 454-entry native schema workload
remains in `tests/native_proxy_schema.py` (see [Nix and CI](../docs/NIX_AND_CI.md)).
