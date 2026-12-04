#!/usr/bin/env sh
# Fast checks that need no Docker (about 10 s): lint + unit/API tests + dashboard lint/typecheck.
#   pip install -r engine/requirements-dev.txt -r decoys/requirements.txt
#   (cd dashboard && npm ci)
# The full end-to-end check against the running stack is scripts/selftest.sh.
cd "$(dirname "$0")/.." || exit 1
set -e
echo "== ruff";              ruff check .
echo "== engine tests";      python -m pytest -q engine/tests
echo "== decoy tests";       python -m pytest -q decoys/tests
if [ -d dashboard/node_modules ]; then
  echo "== dashboard lint";  (cd dashboard && npm run -s lint && npm run -s typecheck)
else
  echo "== dashboard lint skipped (run: cd dashboard && npm ci)"
fi
echo "ALL CHECKS OK"
