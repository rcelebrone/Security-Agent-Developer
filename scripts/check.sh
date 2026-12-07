#!/usr/bin/env bash
# Gate único de qualidade: ruff check + ruff format --check + mypy + pytest.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -n "${PYTHON:-}" ]; then
  PY="$PYTHON"
elif [ -x .venv/bin/python ]; then
  PY=.venv/bin/python
else
  PY=python3
fi

"$PY" -m ruff check .
"$PY" -m ruff format --check .
"$PY" -m mypy src
"$PY" -m pytest
