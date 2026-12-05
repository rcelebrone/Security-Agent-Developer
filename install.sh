#!/usr/bin/env bash
# Instalador do cve-agent: cria o venv, instala o pacote e abre o assistente de configuração.
# Uso: ./install.sh            (interativo)
#      ./install.sh --yes ...  (repasse de flags para `cve-agent setup`, ex.: --repo URL --notify none)
set -euo pipefail

cd "$(dirname "$0")"

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3.12 python3.11 python3; do
    if command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
  done
fi
[ -n "$PY" ] || { echo "erro: Python 3.11+ não encontrado (defina PYTHON=/caminho/python)." >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "erro: é preciso Python 3.11+ (encontrado: $("$PY" -V 2>&1))." >&2; exit 1; }
command -v git >/dev/null 2>&1 || { echo "erro: git não encontrado (apt install git)." >&2; exit 1; }

if [ ! -x .venv/bin/python ]; then
  echo "→ criando .venv"
  rm -rf .venv
  if ! "$PY" -m venv .venv >/dev/null 2>&1; then
    rm -rf .venv
    # sem python3-venv (Debian/Ubuntu): o uv cria o venv sem precisar do ensurepip
    if command -v uv >/dev/null 2>&1; then
      uv venv --quiet --python "$PY" .venv || { rm -rf .venv; echo "erro: falha ao criar o venv com uv." >&2; exit 1; }
    else
      echo "erro: falha ao criar o venv (Debian/Ubuntu: sudo apt install python3-venv, ou instale o uv)." >&2
      exit 1
    fi
  fi
fi
echo "→ instalando cve-agent"
# venvs criados por `uv` não trazem pip: tenta ensurepip e, se preciso, usa o próprio uv
if ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
  .venv/bin/python -m ensurepip --upgrade >/dev/null 2>&1 || true
fi
if .venv/bin/python -m pip --version >/dev/null 2>&1; then
  .venv/bin/python -m pip install --quiet -e .
elif command -v uv >/dev/null 2>&1; then
  uv pip install --quiet --python .venv/bin/python -e .
else
  echo "erro: o venv não tem pip e o uv não foi encontrado (apt install python3-venv)." >&2
  exit 1
fi

echo "→ iniciando o assistente (Ctrl+C cancela sem alterar nada)"
.venv/bin/cve-agent setup "$@"

cat <<MSG

Para usar em qualquer terminal:  source "$PWD/.venv/bin/activate"
Depois: cve-agent status · cve-agent scan-now · cve-agent start
MSG
