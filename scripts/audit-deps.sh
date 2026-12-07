#!/usr/bin/env bash
# Auditoria de CVEs das dependencias instaladas (D13 / CA-13 / E7). Requer rede.
# Falha fechada, classificada pelo JSON do pip-audit (scripts/audit_report.py).
# Saidas: 0 ok | 1 vulneravel | 2 excecoes invalidas
#         3 pip-audit/interpretador ausente | 4 nao foi possivel auditar
# Uso: pip install -e ".[dev]" && scripts/audit-deps.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-python3}"
TIMEOUT=60

if ! command -v "$PY" >/dev/null 2>&1; then
  echo "erro: interpretador '$PY' nao encontrado (defina PYTHON)" >&2
  exit 3
fi
# -I: ignora PYTHONPATH/cwd/site do usuario (nao executa pip_audit.py plantado).
if ! "$PY" -I -m pip_audit --version >/dev/null 2>&1; then
  echo "erro: pip_audit nao encontrado em '$PY' (instale com: pip install -e '.[dev]')" >&2
  exit 3
fi

if ! ignores="$("$PY" -I "$root/scripts/audit_ignore.py" "$root/.pip-audit-ignore")"; then
  exit 2
fi
args=()
if [ -n "$ignores" ]; then
  while IFS= read -r line; do args+=("$line"); done <<<"$ignores"
fi

# Diretorio temporario 0700 (mktemp -d): requirements, JSON, log e cache novo
# (cache descartavel: falta de rede aparece como falha, nunca e mascarada).
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
req="$tmp/requirements.txt"
report="$tmp/report.json"
log="$tmp/pip-audit.log"

# Congela o ambiente (sem o proprio projeto, editavel/fora do PyPI); pins
# validados por ^[A-Za-z0-9._-]+==[A-Za-z0-9._!+-]+$ dentro do helper.
if ! "$PY" -I "$root/scripts/audit_report.py" pins >"$req"; then
  echo "audit-deps: FALHA - nao foi possivel auditar (pins do ambiente invalidos)" >&2
  exit 4
fi

rc=0
"$PY" -I -m pip_audit --strict --no-deps --disable-pip -r "$req" \
  --format json -o "$report" --timeout "$TIMEOUT" --cache-dir "$tmp/cache" \
  ${args[@]+"${args[@]}"} >"$log" 2>&1 || rc=$?

code=0
"$PY" -I "$root/scripts/audit_report.py" check "$report" "$req" "$rc" || code=$?
if [ "$code" -ne 0 ]; then
  cat "$log" >&2
  echo "audit-deps: FALHA (exit $code)" >&2
fi
exit "$code"
