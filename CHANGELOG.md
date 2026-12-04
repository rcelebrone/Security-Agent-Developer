# Changelog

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
