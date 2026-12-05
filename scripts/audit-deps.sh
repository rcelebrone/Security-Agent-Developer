#!/usr/bin/env bash
# Auditoria de CVEs das dependencias instaladas (D13 / CA-13). Requer rede.
# Falha fechada. Saidas: 0 ok | 1 vulneravel | 2 excecoes invalidas
#                       3 pip-audit ausente | 4 nao foi possivel auditar
# Uso: pip install -e ".[dev]" && scripts/audit-deps.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
py="${PYTHON:-python3}"

if ! command -v pip-audit >/dev/null 2>&1; then
  echo "erro: pip-audit nao encontrado (instale com: pip install -e '.[dev]')" >&2
  exit 3
fi

if ! ignores="$("$py" -I "$root/scripts/audit_ignore.py" "$root/.pip-audit-ignore")"; then
  exit 2
fi
args=()
if [ -n "$ignores" ]; then
  while IFS= read -r line; do args+=("$line"); done <<<"$ignores"
fi

# Congela o ambiente instalado (sem o proprio projeto, editavel/fora do PyPI,
# que faria o --strict falhar) e audita exatamente essas versoes.
out="$(mktemp)"
req="$(mktemp)"
trap 'rm -f "$out" "$req"' EXIT
"$py" -I - >"$req" <<'PY'
from importlib.metadata import distributions

pins = {
    f"{d.metadata['Name']}=={d.version}"
    for d in distributions()
    if d.metadata["Name"] and d.metadata["Name"].lower().replace("_", "-") != "cve-agent"
}
print("\n".join(sorted(pins, key=str.lower)))
PY
rc=0
pip-audit --strict --no-deps --disable-pip -r "$req" ${args[@]+"${args[@]}"} >"$out" 2>&1 || rc=$?
cat "$out"
if [ "$rc" -eq 0 ]; then
  echo "audit-deps: OK (nenhuma vulnerabilidade conhecida sem excecao valida)"
  exit 0
fi
if grep -qi "known vulnerabilit" "$out"; then
  echo "audit-deps: FALHA - vulnerabilidades conhecidas encontradas (exit $rc)" >&2
  exit 1
fi
echo "audit-deps: FALHA - nao foi possivel auditar (rede/indice/dependencia ignorada; exit $rc)" >&2
exit 4
