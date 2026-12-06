# Implementation checkpoints

- Preserve CLI/options/argv/TTY and profile compatibility unless a contract change is agreed.
- Validate inputs at the appropriate trust boundary; preserve scoped firewall rules and ordering: guard before application admission/host forwarding, cleanup after failure/termination. Never skip privilege drop or execute user shells as root.
- Test normal and failure paths, shared attach/detach/status/stop, restart and stale resources where affected. Mocks do not replace real backends.
- Privileged tests only in an explicitly agreed environment. Do not change host networking/credentials to make tests pass. Verify Nix packaging and module separately.
- Consolidate knowledge according to AGENTS; do not add runtime mechanisms for engineering checklists.
