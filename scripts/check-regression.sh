#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
python3 - <<'PY'
import sys
import unittest
suite = unittest.defaultTestLoader.discover('tests')
if not suite.countTestCases():
    raise SystemExit('No regression tests discovered')
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
PY
