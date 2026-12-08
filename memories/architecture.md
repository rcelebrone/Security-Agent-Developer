# Memória de Arquitetura (Raiz)

> **Nota:** este arquivo mantém as decisões arquiteturais globais, banco de dados, infraestrutura e os **Requisitos Não Funcionais**. Decisões formais têm ADR em `docs/adr/` (skill `guard`) — aqui vive o estado consolidado.
> **Fronteira:** NÃO coloque regras sistêmicas de código, sintaxe ou formatação (isso vai em `memories/guidelines.md`) nem regras de domínio ou fluxo de usuário/produto (isso vai em `memories/business.md`).
> **Arquitetura Sináptica (Otimização de Tokens):** mantenha este arquivo enxuto (~50–100 linhas) apenas com a visão macro da stack, comandos globais de build/test/deploy e ponteiros. Decisões e aprendizados de componentes/integrações específicas (ex.: "Webhook do Stripe", "Configuração do Redis", "Fila de Pagamentos") DEVEM viver em **Nós Atômicos de Memória** em `memories/implementations/<dominio>-<assunto>.md` com Header Semântico YAML e conexões sinápticas (`connections`), indexados em `memories/implementations/INDEX.md`.
> **Protocolo de atualização:** entradas datadas `[AAAA-MM-DD][Task NNN]`, append-only; em conflito, marque a antiga com `[SUPERSEDED em AAAA-MM-DD]`. Mecânica completa: skill `compound`.

## Requisitos Não Funcionais, Stack e Infra (o que sustenta o app)

- [2026-12-04][bootstrap] Python 3.11+ (venv em 3.12), pacote `cve_agent` (src layout, hatchling). Typer+Rich (CLI), Pydantic v2 (config/modelos), httpx (HTTP async), SQLite stdlib (`~/.cve-agent/state.db`, user_version para migrations), defusedxml, packaging. Qualidade: pytest + pytest-asyncio + pytest-cov, ruff, mypy strict. Comandos: `pytest --cov=cve_agent` · `ruff check .` · `mypy src` · `ruff format .`.

## Fluxos de Dados e Decisões de Arquitetura Sistêmica (como interage)

- [2026-12-04][bootstrap] Pipeline: sources/* (adapters) → orchestrator → scanner (lockfiles + busca de usos) → git_ops/worktree → agents (driver cli|api) → remediation (testes rodados pelo orquestrador, retentativas) → git_ops/pr_creator (`gh`) → notifications/*. Aprovações: approvals/{tokens,server,service}. Daemon: asyncio com backoff e parada graciosa. Estado por (cve, repo) no SQLite.

## Resumo do Ecossistema (dependências principais)

- [2026-12-04][bootstrap] Runtime: pydantic, pyyaml, typer, rich, httpx, packaging, defusedxml. Externos no PATH: git, gh; opcional rg (fallback Python). CLIs de IA (modo local): claude, gemini, aider.

## Modelo de Ameaças
<!-- Mantido pelo Security: superfícies do projeto, controles ativos, decisões de threat modeling. -->

- [2026-12-04][bootstrap] Ver task 001: entrada não confiável = texto de CVE/feeds/saída de testes. Controles: allowlist de ferramentas do agente, delimitadores aleatórios no prompt, `shell=False` nos subprocessos (exceto `sh -c test_command` do config confiável), ambiente do agente sem tokens, redação de segredos em logs, defusedxml, https obrigatório em webhooks, tokens HMAC de uso único (decisão atômica no SQLite), GET de aprovação não decide.
- [2026-12-04][Task 002] `~/.cve-agent/.env` (0600, allowlist de chaves, carregado no callback global da CLI sem sobrescrever o ambiente): ameaças tratadas = injeção via valor, chave fora da allowlist, symlink/FIFO/permissão frouxa (SEC-001/005). Residual: SEC-003 (P3). Ver nó `setup-wizard-secrets`.
- [2026-12-04][Task 005] Threat modeling do hardening do setup (symlink/gravação transacional): decisão-base mantida (recusar symlink; duas fases). Requisitos SEC-001..012 em `docs/todo/005-pendencias-pos-publicacao/security-review.md`: E/S por fd (`O_NOFOLLOW`, `dir_fd`), rollback pré-alocado, validar filhos do home (`repos/`, `state.db`, `config.yaml`), segredos fora de `os.environ`/subprocessos, **Typer sem locals em traceback** (High). ADR 001 aceitável após rev. 2. Pendente: decisões do usuário (SEC-004/002/009). [SUPERSEDED em 2026-12-04 pela entrada abaixo]
- [2026-12-04][Task 005] ADR 001 rev. 2 **Aceito**: decisões do usuário tomadas (SEC-002/003/004/009c recomendado; SEC-007 mitigar; OM-SEC-1..3 aprovadas). Controles: módulo `securefs` (E/S por fd, `O_NOFOLLOW`, `dir_fd`), commit em duas fases com rollback por hardlink, overlay de segredos fora de `os.environ`, Typer sem locals + teste AST, `pip-audit` (extra dev, fail-closed). Resíduos aceitos: pais symlinkados, kill entre dois `replace`, atacante do mesmo uid.

## Dívida Técnica
<!-- Registrada pelo Architect: [AAAA-MM-DD][Task NNN] descrição — impacto — sugestão. O Tech Lead prioriza (P2/P3). -->

- [2026-12-04][bootstrap] Sem dívida registrada ainda.
- [2026-12-04][Task 005] Runtime fora do loader (`config.load_raw`, `Database`/`state.db`, `init`) ainda faz E/S do home por caminho (sem `securefs`); guardrail AST (ADR 001 D11) cobre só os módulos listados — impacto baixo (atacante precisa escrever no home) — sugestão: task futura migrando esses módulos e ampliando a lista do guardrail (P3).
- [2026-12-04][Task 005→008] `approvals/tokens.py` (`load_or_create_secret`, chamado por `runtime.py:76`) lê/cria o segredo HMAC `approval.key` no home por caminho: segue symlink, não checa dono nem `S_ISREG` (FIFO trava), aceita chave vazia/curta (SEC-013, Medium, pré-existente) — permite forjar tokens de aprovar/negar se alguém escrever no home — sugestão: **task 008** (migrar para `securefs`; incluir `sandbox.py:77-85` `shutil.copyfile` de credenciais, Info). Em `KNOWN_DEBT` do guardrail.
- [2026-12-04][Task 008] Planejado (ADR 001 rev. 3, D14–D20): migração de `tokens`/`config`/`database`/`main`/`runtime`/`sandbox` para `securefs`; `KNOWN_DEBT` esvazia. **Resíduo novo (P3):** o `sqlite3` abre `state.db` por caminho (sem API de fd) — mitigado por validação por fd + pré-criação 0600 + recheck de inode (D16); atacante do mesmo uid em home 0700 fora de escopo. As entradas de dívida de `approval.key` e do runtime acima ficam quitadas quando a task 008 for entregue.
- [2026-12-04][Task 002→005] ~~SEC-003 e `.env` não-UTF8~~ — **resolvidos na task 005** (ver nó `home-secure-io`).

## Deploy
<!-- Preenchido no bootstrap ou pelo Ops: procedimento de deploy remoto, comando de smoke/health check,
     estratégia de rollback. SEM esta seção preenchida, deploy remoto NÃO EXISTE para a squad. -->

- [2026-12-04][bootstrap] Sem deploy remoto registrado: existe Dockerfile (modo server), mas não há pipeline de publicação. Deploy remoto NÃO existe para a squad até este procedimento ser preenchido.

## Ambientes
<!-- Matriz de ambientes e variáveis (apenas NOMES, nunca valores reais). Sincronizada com .env.example e README. -->

- [2026-12-04][bootstrap] Variáveis (apenas nomes): ANTHROPIC_API_KEY, GEMINI_API_KEY, OPENAI_API_KEY, GITHUB_TOKEN, NVD_API_KEY, GOOGLE_CHAT_WEBHOOK_URL, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, CUSTOM_WEBHOOK_URL, CVE_AGENT_HOME, SLACK_WEBHOOK_URL, DISCORD_WEBHOOK_URL. Ver `.env.example`. Dev local: `./install.sh` + `cve-agent setup` (task 002).

---
**Instrução para a Squad:** consulte e atualize este arquivo nas decisões técnicas de base (Architect, Security, Ops). Requisitos não-funcionais são memória viva rigorosa deste arquivo.
- [2026-12-07][Task 008] Dívida de `approval.key`, `Database`, `config.load_raw`, `init` e sandbox **quitada** (`KNOWN_DEBT = ()`). Residuais P3 (backlog): SEC-041 (mensagem "divergente" cita backup já consumido após KeyboardInterrupt), SEC-042 (`_copy_backup` sem teto), SEC-043 (dica "remova a linha K"), Review F2 (duplicação em `database.py:70-102`) e F3 (`config.py:192` detecta symlink por texto da exceção), QA D2/D3 (CRLF na chave sem motivo explícito; lacunas de teste de fronteira `now == exp` e `fchmod 0600` de satélite), OM-REV-1..5, OM-QA-1..4, OM-SEC-8..12. Resíduo aceito: sqlite abre `state.db` por caminho.
- [2026-12-08][Task 009] Backlog da 008 fechado (SEC-041..043, F2/F3, D2, OM-QA-3/4, OM-REV-1/3/4, OM-SEC-8/10/11/12). **Dívida P3 aberta:** P15 `securefs.py` em ~957 linhas → converter em pacote `securefs/` (dirs/io/state/key/commit) quando passar de 1000 linhas ou ao precisar de novo módulo do home (reduz a allowlist 6/6 → ≤ 4); P16 mutação ampliada a `tokens/database/sandbox/_value_ok`; P14 allowlist de chaves do `.claude.json` (só com contrato das chaves do `claude`; hoje aceito porque `--strict-mcp-config` impede carregar MCPs — travado por teste); SEC-044 `threading.excepthook` + padrão `chave=valor` no `redact`; SEC-046 `flock` só protege setup×setup e falha fechado em FS com `EBADF/EACCES` (NFS); `database._SATELLITE_SUFFIXES` duplica `securefs._SAT`; smoke clona `HEAD` (opção `--worktree`); `check.sh` poderia falhar (CI) se o hash da mutação divergir; teste de contrato versão×CHANGELOG. Gitignore (re-verificação 004): `state.db*` e `.env.*` amplos podem ocultar `.sample/.template`/docs; `*.log`/`dist`/`build` fora.

