# Changelog

## [0.2.5] - 2026-12-08
### Security
- Home do setup: `commit_pair` toma `flock(LOCK_EX|LOCK_NB)` no fd do home; um segundo `setup` concorrente falha com mensagem fixa (P13). `_copy_backup` com teto de 64 KiB e `fix_mode` só no home exato (P2). Subclasses `SymlinkRefusedError`/`NotRegularError`; `config.py` captura o tipo e um teste AST proíbe `in str(exc)` em `src/` (P5). `database.py` usa `check_state_files` do `securefs` (P4).
- `sys.excepthook` da CLI aplica redação (`redact`) antes de imprimir (P12).
### Changed (efeitos visíveis)
- Setup concorrente agora falha por lock em vez de competir pelo home.
- Mensagem de estado divergente só cita o backup se ele ainda existe (P1); valor legado inválido no `.env` sugere "remova ou corrija a linha <chave>" (P3); `approval.key` com CRLF/espaço final diferencia o motivo "formato" sem vazar conteúdo (P6).
- `scripts/check.sh` roda `pytest --cov=cve_agent --cov-fail-under=93` e avisa ("reexecute a mutação") quando `securefs.py` difere de `scripts/.securefs.sha256` (P8, P9).
- README: `~/.claude.json` (incl. `mcpServers`) é copiado ao perfil do sandbox (P14, filtragem por allowlist rejeitada [A1]).
### Added
- `scripts/smoke-install.sh` (clone temporário + `install.sh --yes`; requer rede, fora do pytest) (P17); testes de fronteira `now == exp`/`fchmod 0600` (P7); contratos README↔script e lista `TESTS` da mutação (P9, P10).
### Notes
- Dívidas P3 adiadas: pacote `securefs/` (P15) e mutação para outros módulos (P16). Decisões de P18/P19 em `docs/done/`.
### Security (re-verificação da task 004)
- `.gitignore` agora cobre backups/temporários do `securefs` (`.cve-agent-rollback-*`, `.cve-agent-tmp-*`, que contêm o `.env` anterior), `approval.key*`, `*.key`, `*.pem`, `.envrc`, `config.yaml.bak`/`~`, `.pip-audit-cache/`, `venv/`, `env/` (SEC-004-R1..R3); teste de contrato deriva os prefixos do `securefs`.
- README corrige o aviso de `~/.claude.json` (copiado ao sandbox, MCPs não carregados por `--strict-mcp-config`; teste trava essa premissa).


## [0.2.4] - 2026-12-07
### Security
- `approval.key` passa a ser lida/criada por `securefs`: symlink, dangling, FIFO, diretório, bits frouxos, dono alheio, vazia, curta, não-hex ou grande demais viram erro fatal de mensagem fixa; criação concorrente segura (`O_EXCL` + publicação por `link`). `ApprovalServer` falha fechado (500 genérico). Fecha SEC-013. Task 008.
- `Database`/`state.db`, `config.load_raw` e `init` migrados para E/S segura: `state.db`, `-wal`, `-shm`, `-journal` symlink/FIFO/dono alheio são recusados; recheck de inode antes da migração; `config.yaml` symlinkado é recusado em `init --force`. Guardrail AST com `KNOWN_DEBT = ()`.
- Sandbox: credenciais do Claude copiadas sem seguir symlink, só arquivo regular (limites 1 MiB / 16 MiB), 0600.
- `.env`: separadores de linha Unicode e controles (C0/C1, U+2028/9, substitutos) recusados; ida e volta testada. `CVE_AGENT_HOME=""` usa o home padrão.
- Rollback do setup: backup `.cve-agent-rollback-*` preservado e citado pelo nome na mensagem de estado divergente; `KeyboardInterrupt` coberto; `state.db` criado só pela execução é removido na falha.
- `CVE_AGENT_DEBUG=1` mostra só classe e `arquivo:linha em função`.
- `scripts/audit-deps.sh` hermético (`$PYTHON -m pip_audit`, JSON, falha fechada, exit 0..4, teto de 180 dias no `.pip-audit-ignore`).
### Changed (efeitos visíveis)
- `approval.key` inválida agora aborta (antes era aceita); para rotacionar, remova o arquivo.
- `.env` legado com valor vazio, `\t` ou separador Unicode falha no merge do setup, citando só a chave.
- Em runtime o home exato é corrigido para 0700, com aviso. Credenciais symlinkadas no sandbox são puladas com aviso.
### Added
- `scripts/check.sh` (ruff + format + mypy + pytest), `scripts/mutation-securefs.py` (187 mutantes, 0 injustificados), `scripts/audit_report.py`, `diagnostics.py`.
### Notes
- Decisões A1..A16 desta versão foram tomadas sob mandato de autonomia (usuário ausente) e aguardam revisão; ver `docs/done/008-melhorias-pos-verificacao-005/task.md`.

## [0.2.3] - 2026-12-04
### Security
- Novo módulo `securefs` (E/S do home por fd, `O_NOFOLLOW`, `dir_fd`): o setup recusa `~/.cve-agent` e filhos (`repos/`, `state.db*`, `config.yaml`) que sejam symlink ou de outro dono; home do usuário com permissão frouxa é corrigido para 0700 com aviso. Fecha SEC-003. Task 005.
- `.env` e `config.yaml` gravados em duas fases com rollback (nunca ficam divergentes); temporários 0600 com `O_EXCL`; `.env` lido por fd com limite de 64 KiB.
- Erros inesperados do setup viram mensagem fixa (classe + errno) e o Typer não imprime mais variáveis locais, então segredos não vazam em traceback.
- Segredos digitados no assistente ficam fora de `os.environ`; `gh`/`git` do setup rodam com ambiente explícito (só `GITHUB_TOKEN`).
- Loader de runtime alinhado: home com symlink faz o `.env` ser ignorado com aviso.
- Clone existente em `repos/<owner>-<repo>` só é reutilizado se o `origin` bater (colisão `a-b/c` vs `a/b-c`).
### Fixed
- `.env` não-UTF-8 agora gera aviso em stderr (sem conteúdo) em vez de ser ignorado em silêncio.
- `org/repo.git.git` é recusado; um único `.git` é removido do nome do repositório.
- README: URL real do clone.
### Added
- `scripts/audit-deps.sh` (`pip-audit` sobre os pins do ambiente, falha fechada) e `.pip-audit-ignore` com expiração; extra `dev` com `pip-audit`.
- Guardrails: teste AST para `typer.Typer(` sem `show_locals=False` e para E/S por caminho nos módulos do home.
### Known limitations
- `approvals/tokens.py` (`approval.key`), `config.load_raw`, `Database`/`state.db` e `init` ainda faziam E/S por caminho (resolvido na 0.2.4).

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
