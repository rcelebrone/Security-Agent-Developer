#!/usr/bin/env bash
# Smoke do instalador: clona o repo local num diretório temporário, roda install.sh
# não interativo com CVE_AGENT_HOME temporário e confere o entry point.
# Requer rede (pip install das dependências). Fora do pytest.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "→ bash -n install.sh"
bash -n "$root/install.sh"
if command -v shellcheck >/dev/null 2>&1; then
  echo "→ shellcheck"
  shellcheck "$root/install.sh" "$root/scripts/smoke-install.sh"
else
  echo "AVISO: shellcheck não encontrado; verificação estática pulada." >&2
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "→ clonando (HEAD de) $root em $tmp/clone"
git clone --quiet "$root" "$tmp/clone"

export CVE_AGENT_HOME="$tmp/home"
mkdir -p "$CVE_AGENT_HOME"
chmod 0700 "$CVE_AGENT_HOME"

echo "→ install.sh --yes"
(cd "$tmp/clone" && ./install.sh --yes --repo "$tmp/clone" --notify none)

echo "→ conferindo .venv/bin/cve-agent --help"
"$tmp/clone/.venv/bin/cve-agent" --help >/dev/null

echo "smoke-install: OK"
