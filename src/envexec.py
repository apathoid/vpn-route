#!/usr/bin/env python3
"""Unprivileged environment restoration after the root helper has dropped all IDs/caps."""
import json
import os
from pathlib import Path
import sys


def main():
    if len(sys.argv) < 3:
        raise SystemExit('vpn-route: missing command for namespace entry')
    source = Path(sys.argv[1])
    if source.is_symlink() or not source.is_file():
        raise SystemExit('vpn-route: invalid environment file')
    if source.stat().st_uid != os.getuid() or (source.stat().st_mode & 0o077):
        raise SystemExit('vpn-route: unsafe environment file ownership or permissions')
    environment = json.loads(source.read_text(encoding='utf-8'))
    if not isinstance(environment, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and '\x00' not in k and '\x00' not in v and '=' not in k
        for k, v in environment.items()
    ):
        raise SystemExit('vpn-route: invalid environment snapshot')
    os.execvpe(sys.argv[2], sys.argv[2:], environment)


if __name__ == '__main__':
    main()
