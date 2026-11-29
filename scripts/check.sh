#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
python3 -m unittest discover -s tests -v
python3 - <<'PY'
import ast, json
from pathlib import Path
for p in [*Path('src').glob('*.py'), *Path('tests').glob('*.py')]:
    ast.parse(p.read_text(), filename=str(p))
for p in [*Path('examples').rglob('*.json'), *Path('examples').rglob('*.json.sample')]:
    json.loads(p.read_text())
print('Python syntax and JSON examples: PASS')
PY
for file in src/*.sh scripts/*.sh completions/*.bash; do bash -n "$file"; done
printf 'Bash syntax: PASS\n'
