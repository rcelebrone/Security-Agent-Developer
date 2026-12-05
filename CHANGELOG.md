# Changelog

## [0.2.2] - 2026-12-04
### Security
- `.gitignore` passa a cobrir configuração local (`config.yaml`, `.env.*`, `state.db*`, `approval.key`, `.cve-agent/`); teste `tests/test_gitignore.py` trava a regra. Task 004.

## [0.2.1] - 2026-12-04
### Fixed
- `install.sh`: sem `python3-venv` (Debian/Ubuntu), usa `uv venv` como fallback em vez de abortar. Task 003.
### Changed
- README enxuto: instalação em 2 comandos, uso em 3, detalhes em bloco colapsável.

## [0.2.0] - 2026-12-04
### Added
- `cve-agent setup`: assistente interativo (IA, repositório por URL GitHub ou caminho, política, notificação com teste de envio) e modo não interativo `--yes`. Task 002.
- `install.sh`: cria o venv, instala o pacote e abre o assistente.
- Segredos em `~/.cve-agent/.env` (0600), carregados automaticamente pela CLI; `config.yaml` guarda só `${VAR}`.
### Security
- `.env`: allowlist de chaves, sem sobrescrever o ambiente, lido só se for arquivo regular do próprio usuário, sem symlink e sem acesso de grupo/outros; FIFO/diretório ignorados sem travar.
- Erros e saída do assistente passam por redação de segredos; `sandbox: none` e `auto_pr` só com confirmação explícita.
### Known limitations
- SEC-003 (symlink em `~/.cve-agent` e gravação não transacional de `.env`+`config.yaml`, P3) e `.env` não-UTF8 ignorado sem aviso (P3).

## [0.1.0] - 2026-12-04
### Added
- cve-agent: ingestão de CVEs (OSV, GitHub Advisories, NVD, RSS/JSON/CISA KEV), estado e dedup em SQLite, scanner de lockfiles + busca de uso no código.
- Remediação por agente de IA em git worktree isolado (`fix/security-<CVE_ID>`), PR via `gh` (Draft se testes falham), sem auto-merge.
- Drivers `cli` (claude/gemini/aider logados) e `api` (Anthropic/Gemini/OpenAI), daemon, webhooks (Google Chat, Telegram, Slack/Discord, genérico), Dockerfile.
- Aprovação de permissões por webhook com links HMAC de uso único e CLI `approve|deny`.
### Security
- Sandbox bubblewrap fail-closed, env por allowlist, git sem hooks, allowlist de comandos com validação de argumentos (+ hook PreToolUse no claude), perfil de CLI descartável, allowlist de arquivos alterados, redação de segredos.
### Known limitations
- Ver docs/todo/001-cve-auto-patcher/task.md § Riscos Aceitos / Dívida.
