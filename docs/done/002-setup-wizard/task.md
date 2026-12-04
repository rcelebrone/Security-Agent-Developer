# Task 002 — Instalador interativo (`cve-agent setup`) para onboarding do dev

**Tipo:** feature
**Status:** 📦 entregue
**Prioridade:** P1 · **Branch:** feat/002-setup-wizard · **Criada:** 2026-12-04
**Retomar em:** —
**Retro:** —

## Demanda
"Pensando em dev experience, tem que ser algo bem simples: crie um instalador passo a passo para quando o dev subir local esse projeto; ele responde as perguntas e deixa configurado o que precisar pra rodar com o mínimo de esforço. Depois fecha o ciclo — vou criar um repositório pra subir no GitHub."

## User Stories
- **US001** — Como dev que acabou de clonar o projeto, quero rodar um único comando e responder perguntas guiadas para ter o cve-agent configurado (IA, repositório alvo, notificação) sem editar YAML à mão.
- **US002** — Como dev, quero que o instalador valide o ambiente (git, gh, claude, bwrap) e me diga exatamente o que falta e como resolver.
- **US003** — Como dev, quero que segredos (webhook, chaves) nunca fiquem no `config.yaml` nem apareçam na tela/logs, e que eu possa testar a notificação antes de terminar.

## Gate de Completude (PO)
| # | Pergunta | Resposta |
|---|---|---|
| 1 | O escopo está claro? | **Dentro:** (a) `install.sh` na raiz (cria `.venv`, `pip install -e .`, chama `cve-agent setup`); (b) comando `cve-agent setup` interativo (Typer/Rich) que: checa pré-requisitos; escolhe modo de IA (cli: claude/gemini/aider · api: anthropic/gemini/openai); cadastra repositório (URL GitHub ou caminho local; clone via `gh repo clone`; detecta branch padrão e comando de testes; política default `notify_only`); configura notificação (Google Chat/Slack/Discord/Telegram/genérico/nenhuma) com teste de envio; oferece rodar `scan-now`; (c) segredos em `~/.cve-agent/.env` (0600) carregado automaticamente pela CLI; (d) README + `.env.example` atualizados. **Fora:** instalação de `gh`/`claude`/`bwrap` pelo script (apenas diagnóstico + instrução), GUI, Windows nativo, deploy remoto, publicação no GitHub (feita pelo usuário). |
| 2 | O comportamento esperado está descrito? | Ver CAs. Re-execução é idempotente: pergunta antes de sobrescrever; repositório de mesmo nome é atualizado/ignorado com confirmação; `--yes`/flags dispensam perguntas (não-interativo para CI/Docker). |
| 3 | Edge cases e "resolvido"? | Entrada vazia usa default; Ctrl+C aborta sem deixar config pela metade (escrita atômica ao final); `gh` não autenticado → orienta `gh auth login` e permite seguir só com caminho local; clone já existente reutilizado; URL inválida/https não-GitHub → erro claro; teste de webhook falha → usuário escolhe salvar mesmo assim ou refazer; sem `bwrap` → oferece `sandbox: none` com aviso explícito (nunca silencioso). "Resolvido" = dev sai do setup com `cve-agent status` verde e (se quiser) um `scan-now` executado. |
| 4 | Dependências externas? | `git`, `gh` (opcional p/ clone), `claude|gemini|aider` (modo cli), `bwrap`, API de webhook escolhida (só no teste de envio, https). Nenhuma nova dependência Python (typer/rich/httpx/pyyaml já existem). |
| 5 | Regras de negócio em `memories/business.md`? | Sim: PRs nunca em merge automático e política conservadora; o instalador mantém `notify_only` como default e exige confirmação explícita para `auto_pr`. Sandbox fail-closed preservado (`none` só por opt-out consciente). |

**Premissas assumidas:** nenhuma
<!-- Segurança: o tratamento de segredos NÃO é premissa — deriva das regras já vigentes (config usa ${VAR}; guidelines: "nunca logar URLs de webhook/tokens"; threat model da task 001). -->

## NFRs
- DX: caminho feliz em ≤ 6 perguntas e < 3 min; defaults sensatos; mensagens em pt-BR.
- Segurança/PII: segredos só em `.env` 0600 (diretório 0700), entrada oculta (`hide_input`), redação em qualquer eco/erro; sem rede exceto teste de webhook (https) e `gh clone`.
- Portabilidade: Linux/macOS/WSL, Python ≥ 3.11. Sem dependências novas.
- Testabilidade: lógica em funções puras + subprocessos via `cve_agent.proc` (injetável).

## DoD (Critérios de Aceite)
- [x] **CA-1** (US001): Dado um clone limpo, quando o dev roda `./install.sh`, então `.venv` é criado, o pacote instalado e `cve-agent setup` iniciado.
- [x] **CA-2** (US001): Dado `cve-agent setup` com respostas válidas, quando termina, então `config.yaml` é válido (`load_config` OK), contém o repositório com branch padrão detectada e `test_command` sugerido, e `cve-agent status` retorna 0.
- [x] **CA-3** (US001): Dado uma URL GitHub, quando o dev informa, então o repo é clonado em `~/.cve-agent/repos/<nome>` (ou reutilizado se existir) e cadastrado com o caminho local.
- [x] **CA-4** (US002): Dado `gh`/`bwrap`/CLI de IA ausentes, quando o setup roda, então cada ausência é listada com instrução de correção e o setup não quebra; sem `bwrap` pergunta sobre `sandbox: none`.
- [x] **CA-5** (US003): Dado um webhook informado, quando salvo, então a URL/token vai só para `~/.cve-agent/.env` (modo 0600), `config.yaml` referencia `${VAR}` e a URL não aparece em stdout/stderr.
- [x] **CA-6** (US003): Dado `.env` existente, quando qualquer comando da CLI roda, então as variáveis são carregadas sem sobrescrever o ambiente já exportado.
- [x] **CA-7** (US003): Dado um webhook, quando o dev aceita testar, então uma mensagem de teste é enviada via notifier existente e o resultado (ok/falha sem URL) é mostrado.
- [x] **CA-8** (US001): Dado re-execução do setup, quando já existe config/repo, então nada é sobrescrito sem confirmação e o resultado é idempotente.
- [x] **CA-9** (US001): Dado `--yes` com flags, quando roda sem TTY, então configura sem prompts (default `notify_only`; `auto_pr` exige flag explícita).
- [x] **CA-10**: `pytest --cov=cve_agent`, `ruff check .`, `mypy src` passam; README e `.env.example` documentam o fluxo.

## Notas do Architect
- **Impacto:** novo módulo `src/cve_agent/setup_wizard.py` (lógica) + comando `setup` em `main.py` + callback Typer que carrega `~/.cve-agent/.env`; `install.sh` na raiz. Sem novo componente estrutural nem dependência; reutiliza `config.py` (modelos/validação), `notifications/factory`, `proc.run_cmd`. ADR não necessário.
- **Superfície Sensível tocada → 🔒 Security (threat modeling, secrets):** (1) `.env` com segredos: diretório 0700, arquivo 0600 criado com `os.open(..., 0o600)` + escrita atômica (tmp + `os.replace`), valores validados (sem `\n`/`\r`/NUL — impede injeção de variáveis) e quoting; (2) entradas oculta e jamais ecoadas; erros passam por `Redactor`; (3) `config.yaml` guarda apenas `${VAR}`; (4) carga do `.env` nunca sobrescreve `os.environ`, e só aceita chaves em allowlist (nomes conhecidos), evitando que um `.env` adulterado injete `PATH`/`LD_PRELOAD`/`GIT_*`; (5) URL/owner/nome de repo validados por regex antes de virar caminho/argv (sem path traversal; `gh repo clone` por argv, sem shell; `--` antes de posicionais); (6) `test_command` sugerido é só uma sugestão editável — continua vindo do config confiável; (7) teste de webhook só `https` (reuso de `validate_webhook_url`); (8) `install.sh` sem `curl | sh`, sem sudo, `set -euo pipefail`.
- Atualizar `memories/architecture.md § Ambientes` (novo `.env` no home) via compound.

## Checklist de Implementação (TL)
### Grupo G1 — arquivos: src/cve_agent/setup_wizard.py, src/cve_agent/main.py, install.sh, tests/test_setup_wizard.py, README.md, .env.example · depende de: —
- [x] **T001** [P1] `setup_wizard.py`: helpers puros — `parse_repo_ref` (URL/owner/repo/caminho, regex estrita), `detect_test_command`, `detect_default_branch`, `check_prereqs`. Verificação: testes unitários dos helpers.
- [x] **T002** [P1] `setup_wizard.py`: `.env` seguro — `write_env_file` (0700/0600, atômico, merge, validação de valor) e `load_env_file` (allowlist, sem override). Verificação: testes de permissão, injeção de `\n`, não-override, chave fora da allowlist.
- [x] **T003** [P1] `setup_wizard.py`: `run_wizard` interativo (IA, repo+clone, notificação+teste, sandbox, scan opcional) com escrita atômica de config e modo `--yes`. Verificação: testes com `CliRunner(input=...)` e `proc` falso.
- [x] **T004** [P1] `main.py`: comando `setup` + callback que carrega `.env`; erros via `_fail`. Verificação: teste de CLI (CA-2, CA-6, CA-8, CA-9).
- [x] **T005** [P2] `install.sh` (venv + pip + `cve-agent setup`, idempotente) + README e `.env.example`. Verificação: `bash -n install.sh`, shellcheck se disponível, leitura do README.

### Gates
- [x] QA aprovado (`qa-report.md`)
- [x] Security liberado (`security-review.md` | não se aplica)
- [x] Review aprovado (`review.md`)
- [x] Entrega fechada + DoD validado pelo PO

## Riscos Aceitos
- nenhum

## Evidências
- `pytest --cov=cve_agent` → **171 passed** (33 novos em tests/test_setup_wizard.py); cobertura total 92%, `setup_wizard.py` 88%.
- `ruff check .` → All checks passed! · `mypy src` → Success: no issues found in 48 source files.
- Smoke real: `CVE_AGENT_HOME=<tmp> ./install.sh --yes --repo <clone local> --name self` → venv ok, setup concluído, `cve-agent status` → "repositórios: 1 · fontes ativas: 4"; config.yaml/state.db 0600 em dir 0700. (Smoke achou bug: venv do `uv` sem pip → corrigido com fallback ensurepip/uv no install.sh.)
- Iteração 1 (devolução): `pytest --cov=cve_agent` → **179 passed** (+8 testes de regressão: redação com segredo sentinela, `.git` em owner/repo, .env com modo/dono/symlink inseguro, reset de driver, troca de segredo, branch insegura, teste do webhook certo); `ruff check .` ok; `mypy src` ok; smoke `./install.sh --yes` em CVE_AGENT_HOME temporário → `cve-agent status` ok.
- Iteração 2 (SEC-005): `pytest --cov=cve_agent` → **181 passed** (+2: FIFO/diretório como `.env` sem travar/crashar, fd fechado); `ruff check .` ok; `mypy src` ok.
- Ops (build check): `pytest` 181 passed · `ruff check .` ok · `mypy src` ok · dependency-lock: nenhuma dependência alterada (só `version`) · commit validado por `dotagents-commit-check.sh` (exit 0).
- `bash -n install.sh` ok (shellcheck não instalado).

## Arquivos Alterados
| Arquivo | Mudança |
|---|---|
| src/cve_agent/setup_wizard.py | novo: helpers, `.env` seguro, wizard |
| src/cve_agent/main.py | comando `setup` + callback que carrega `.env` |
| install.sh | novo: venv + install + `cve-agent setup` |
| tests/test_setup_wizard.py | novo: 33 testes |
| README.md, .env.example | fluxo de instalação e novas variáveis |
| pyproject.toml, src/cve_agent/__init__.py, CHANGELOG.md | bump 0.2.0 + changelog |

## Decisões Técnicas e Consolidações Autônomas
- Segredos em `~/.cve-agent/.env` (0600) em vez de `config.yaml`: mantém a convenção `${VAR}` e funciona igual em Docker (env vars).

## Log
- 2026-12-04 14:30 — PO: criada → em-refinamento — task criada a partir da demanda.
- 2026-12-04 14:31 — PO: em-refinamento → spec-aprovada — Gate de Completude escrito; sem lacunas bloqueantes; nenhuma premissa.
- 2026-12-04 14:32 — Architect: avaliou — Superfície Sensível (segredos/entrada→argv) tocada, sem fast-track; threat model nas Notas; Security entra no fan-out.
- 2026-12-04 14:33 — TL: spec-aprovada → planejada — checklist G1 criada (grupo único, sequencial; sem fan-out de implementação).
- 2026-12-04 14:35 — Developer: planejada → em-implementacao — início da implementação (G1).
- 2026-12-04 14:40 — Developer: em-implementacao → em-verificacao — T001–T005 concluídos, suíte completa verde; fan-out QA ∥ Security ∥ Review.
- 2026-12-04 14:55 — TL (join): em-verificacao → em-implementacao — QA ✅ (Sev3 D1,D2; Sev4 D3) · Security ✅ LIBERADO (SEC-001 Medium; SEC-002/003/004 Low) · Review ❌ CHANGES_REQUESTED (RV-1..RV-4). Devolução consolidada (Iteração 1/3): RV-1/SEC-004/D3 redação de erros; RV-2 `.git` em owner/repo; RV-3 reset de ai_agent ao trocar driver; RV-4 permitir trocar segredo existente; SEC-001 checar dono/modo do .env; SEC-002 validar base_branch; D1 testar o webhook recém-configurado; D2 install.sh com venv parcial. SEC-003 → dívida P3 (compound).
- 2026-12-04 15:10 — Developer: em-implementacao → em-verificacao — devolução 1/3 aplicada (RV-1..4, SEC-001/002/004, D1, D2); re-verificação do delta.
- 2026-12-04 15:25 — TL (join 2): QA ✅ (it. 2/3) · Review ✅ APPROVED (it. 2/3) · Security ✅ LIBERADO com SEC-005 (Medium, novo: FIFO/dir como .env). Decisão TL: corrigir (regressão do próprio fix de SEC-001, hang em todo comando). SEC-003 (Low) → dívida P3.
- 2026-12-04 15:30 — Developer: SEC-005 corrigido (O_NONBLOCK|O_CLOEXEC + S_ISREG + fechamento de fd) + 2 testes; RV-7 limpo. Re-despacho: Security (delta, it. 3/3).
- 2026-12-04 15:40 — TL (join final): em-verificacao → aprovada-para-entrega — QA ✅ 2/3 · Review ✅ APPROVED 2/3 · Security ✅ LIBERADO 3/3 (SEC-005 resolvido; Critical/High: 0; sem Aceites de Risco). Dívida registrada p/ compound: SEC-003 (symlink/transacionalidade, P3), `.env` não-UTF8 ignorado sem aviso (P3), RV-8.
- 2026-12-04 15:50 — Ops: gate [S] confirmado pelo usuário — bump 0.2.0, changelog e commit local (sem push, sem deploy remoto).
- 2026-12-04 16:00 — PO: aprovada-para-entrega → entregue — DoD CA-1..CA-10 validado; sem premissas nem aceites de risco ativos.
- 2026-12-04 16:01 — TL: compound iniciado (memórias, harness, arquivamento).
