#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --source-only ) ]]; then
    echo 'Usage: check-static.sh [--source-only]' >&2
    exit 2
fi
python3 - <<'PY'
import ast, json
from pathlib import Path
for directory in ('src', 'tests', 'scripts'):
    paths = sorted(Path(directory).rglob('*.py'))
    if not paths:
        raise SystemExit(f'No Python sources in {directory}')
    for p in paths:
        ast.parse(p.read_text(encoding='utf-8'), filename=str(p))
for directory in ('examples', 'tests/fixtures'):
    paths = sorted(p for p in Path(directory).rglob('*')
                   if p.is_file() and p.name.endswith(('.json', '.json.sample')))
    if not paths:
        raise SystemExit(f'No JSON fixtures in {directory}')
    for p in paths:
        json.loads(p.read_text(encoding='utf-8'))
print('Python syntax and JSON examples/fixtures: PASS')
PY
for file in src/*.sh scripts/*.sh completions/*.bash; do bash -n "$file"; done
printf 'Bash syntax: PASS\n'
if [[ $# -eq 0 ]]; then
    python3 -m unittest discover -s scripts -p test_check_docs.py -v
    python3 scripts/check-docs.py
fi
