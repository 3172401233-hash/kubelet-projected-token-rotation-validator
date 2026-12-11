#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON:-python3}"

echo "== compileall =="
"$PYTHON_BIN" -m compileall -q kubelet_projected_token_rotation_validator tests run_validator.py

echo "== unittest =="
"$PYTHON_BIN" -m unittest discover -s tests -p 'test_*.py' -v

echo "== acceptance =="
"$PYTHON_BIN" run_validator.py acceptance

echo "== quickstart example =="
"$PYTHON_BIN" examples/quickstart.py >/tmp/kpt-quickstart.out
cat /tmp/kpt-quickstart.out

echo "All Kubelet projected token rotation validator checks passed."
