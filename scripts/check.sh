#!/usr/bin/env bash
# Gate único de qualidade: ruff check + ruff format --check + mypy + pytest (cobertura >= 93%).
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
"$PY" -m pytest --cov=cve_agent --cov-fail-under=93

# --- aviso mutação (nunca falha o gate)
_sf_hash_file="scripts/.securefs.sha256"
if [ -f "$_sf_hash_file" ] && [ -f src/cve_agent/securefs.py ]; then
  _sf_expected="$(cut -d' ' -f1 "$_sf_hash_file" || true)"
  _sf_actual="$(sha256sum src/cve_agent/securefs.py | cut -d' ' -f1 || true)"
  if [ "$_sf_expected" != "$_sf_actual" ]; then
    echo "AVISO: securefs.py mudou desde a última mutação; reexecute a mutação:" >&2
    echo "       $PY scripts/mutation-securefs.py (depois grave o hash em $_sf_hash_file)" >&2
  fi
fi
# --- fim aviso mutação
