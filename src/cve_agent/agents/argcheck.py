"""Validação de argumentos de comandos do agente. SOMENTE stdlib: este arquivo também roda como
hook PreToolUse dentro do sandbox do `claude` (SEC-019), onde o pacote cve_agent não existe."""

from __future__ import annotations

import json
import re
import shlex
import sys

CONTROL = re.compile(r"[\x00-\x1f\x7f]")
BAD_FLAGS = (
    "--registry", "--userconfig", "--globalconfig", "--prefix", "--index-url",
    "--extra-index-url", "--find-links", "--trusted-host", "--output", "--no-index", "--config",
    "--cache", "--cwd", "--ext-diff", "--exec", "--allow-root", "--proxy", "--https-proxy",
    "--no-ignore-scripts", "--ignore-scripts=", "--script-shell", "--global-option",
    "--install-option", "--target", "--user", "--root", "--pyargs", "--rootdir", "--confcutdir",
    "--toolexec", "-toolexec", "--manifest-path", "--config-file", "--constraint", "--requirement",
    "--editable", "--plugin", "--require", "--import", "--loader",
)  # fmt: skip
BAD_SHORT = {"-i", "-f", "-C", "-o", "-c", "-r", "-p", "-e", "-t", "-m", "-I"}
PM_HEADS = {"npm", "yarn", "pnpm", "pip", "pip3", "uv", "poetry", "go", "cargo", "pytest", "python"}


def dangerous_token(tok: str) -> bool:
    """Flags que mudam origem de pacotes/escrita fora do worktree e specs que não são pacote."""
    low = tok.lower()
    if low.startswith(BAD_FLAGS) or tok in BAD_SHORT:
        return True
    if "://" in tok or low.startswith(("git+", "file:", "link:", "workspace:")):
        return True
    if (
        ":" in tok and "::" not in tok and not tok.startswith("-")
    ):  # github:x/y, user@host:path, x@github:evil/x
        return True
    if tok == "." or tok.startswith(("./", "/", "~")):
        return True
    return ".." in tok.split("/")


def check_command(command: str) -> str | None:
    """None se ok; senão o motivo. Aplica-se a qualquer gerenciador/teste conhecido."""
    if CONTROL.search(command):
        return "caracteres de controle"
    try:
        tokens = shlex.split(command)
    except ValueError:
        return "aspas não balanceadas"
    if not tokens:
        return "comando vazio"
    if tokens[0] in PM_HEADS:
        bad = [t for t in tokens[1:] if dangerous_token(t)]
        if bad:
            return f"argumento não permitido: {bad[0]}"
    return None


def main() -> int:  # hook PreToolUse (Bash): exit 2 bloqueia e devolve o motivo ao agente
    try:
        data = json.load(sys.stdin)
        cmd = str((data.get("tool_input") or {}).get("command", ""))
    except (ValueError, AttributeError):
        print("cve-agent: entrada de hook inválida", file=sys.stderr)
        return 2
    reason = check_command(cmd)
    if reason:
        print(f"cve-agent bloqueou o comando: {reason}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
