# QA Report — Task 009

**Executor:** 🧪 QA Specialist · **Data:** 2026-12-08 · **Iteração:** 1/3

## Escopo e Ambiente
Branch `chore/009-fechar-pendencias`, alterações não commitadas (git status/diff). Linux (WSL2), `.venv/bin/python`. Experimentos com `CVE_AGENT_HOME`/diretórios temporários e mutações em cópia, tudo em `/tmp/claude-1000/s/600004058459/scratchpad` (repo, task.md e git intocados por mim). Observação: durante o gate apareceram mudanças em `.gitignore` e `docs/done/004-.../reverificacao-009*.md` (obra do P18/outros gates em paralelo, não minha).

## Execução
| Verificação | Comando / Método | Resultado |
|---|---|---|
| Gate único | `bash scripts/check.sh` (re-executado por mim) | ✅ rc=0; ruff, format, mypy ok; `919 passed in 44.51s`; cobertura 94,16% (>= 93%); sem AVISO de mutação (hash de `securefs.py` = `scripts/.securefs.sha256`) |
| Suíte completa 2ª vez (após demais gates) | `.venv/bin/python -m pytest -q` | ✅ 932 passed (árvore cresceu com arquivos de outros gates) |
| CA-1 P1 (backup só se existe) | commit_pair com `os.replace` forçado a falhar na 2ª chamada | ✅ `falha ao gravar o config.yaml; .env restaurado`, home = só `.env` antigo. Mutação M3 (`_existing` sempre cita) → teste falha |
| CA-1 P2 (teto 64 KiB) | `_copy_backup` direto com 65536 / 65537 / 200000 bytes | ✅ 65536 copiado; 65537 e 200000 → `SecureFsError: o .env atual excede o limite de 65536 bytes; recusado`, sem resto de backup parcial. Mutação M2 (teto 128K) → teste falha |
| CA-1 P3, P4, P5 | suíte + mutação M6 (`except SymlinkRefusedError`→outro tipo) | ✅ M6 morta; teste AST proíbe `in str(exc)` presente na suíte |
| CA-1 P6 (CRLF) | `approval.key` com CRLF, espaço final, curta, válida | ✅ CRLF/espaço/curta → `KeyFileError` fixa + `motivo: formato (...)`, sem vazar hex, `__context__` None; válida → 32 bytes. Mutação M4 (`strip()`) → morta |
| CA-1 P7 (`now==exp`, fchmod satélite) | suíte | ✅ passam (ver 919/932) |
| CA-2 P8 | `check.sh` | ✅ `Required test coverage of 93% reached. Total coverage: 94.16%` |
| CA-2 P9 | cópia sem `test_commit_pair_invariants.py` em `TESTS`; hash em `scripts/.securefs.sha256` | ✅ teste de TESTS falha na cópia; hash atual bate; aviso só informativo (não falha) |
| CA-2 P10 | trocar "versões efetivamente instaladas" no README (cópia) | ✅ `test_readme_environment_pins_contract` falha |
| CA-3 P11 | task cita "24 processos"; achado: já existiam testes (16 processos) | ⚠️ ver D3 |
| CA-3 P12 excepthook | script real: `httpx.ConnectError` com segredo registrado (`set_secrets`) + `ghp_...`; M5 (hook sem redact) | ✅ saída `https://x/bot/***/send ***`; M5 morta. Sem registro e sem padrão conhecido (URL Slack) o texto sai cru: é a semântica do `redact`, não do hook |
| CA-3 P13 flock | 2 threads/2 fds: A em `commit_pair` com `before_commit` dormindo 1,5s, B tenta | ✅ B → `outro setup parece estar em andamento no home; aguarde e tente novamente`; A conclui (`.env`=A); B após liberar conclui; home sem resíduos (`.env`, `config.yaml`). M1 (LOCK_SH) morta |
| CA-4 P14–P16 | README + `memories/architecture.md` | ⚠️ README avisa `.claude.json`/`mcpServers` ✅; dívida P15/P16 (gatilho "1000 linhas") **ausente** de `memories/architecture.md` (ver D2) |
| CA-5 P17 | `bash scripts/smoke-install.sh` real | ✅ `smoke-install: OK` (9 s; shellcheck ausente → AVISO, só `bash -n`); `tests/test_smoke_install.py` na suíte |
| CA-6 P18 | existência | ✅ `docs/done/004-gitignore-local-config/reverificacao-009.md` e `-security.md` presentes (conteúdo é do gate respectivo; não avaliado aqui) |
| CA-7 P19 | grep | ✅ "Anexo de decisão (task 009...)" em `docs/done/002-setup-wizard/{qa-report,review}.md`; `tests/test_repo_ref.py` e `test_setup_e2e.py` presentes |
| CA-8 | versão/CHANGELOG/arquivamento | ⚠️ CHANGELOG tem 0.2.5; `pyproject.toml` e `__init__.py` ainda `0.2.4`; 006/007 ainda em `docs/todo/` (ver D1, D2). Mutação do securefs: relatório do Developer (190 mutantes, 0 injustificados) não re-executada por mim (≈ longa); substituída por 6 mutações próprias, todas mortas |

Mutação sanity própria (cópia de `src/tests` em `scratchpad/mut`, sobre 439 testes das áreas tocadas): M1 lock SH, M2 teto 128K, M3 backup sempre citado, M4 `strip()` na chave, M5 hook sem redact, M6 tipo de symlink → **6/6 mortas**, baseline 439 passed.

## Defeitos Encontrados
- **[D1][Sev3]** Versão não incrementada: `pyproject.toml:7` e `src/cve_agent/__init__.py:1` = `0.2.4`, mas CHANGELOG já descreve `0.2.5` e o CA-8 exige 0.2.5. Provavelmente passo do Ops; garantir antes do commit.
- **[D2][Sev3]** Pendências de fechamento fora do código (esperadas para Ops/compound, mas o DoD as lista): dívida P15/P16 não registrada em `memories/architecture.md` (CA-4); tasks 006/007 ainda em `docs/todo/` (CA-8).
- **[D3][Sev4]** Descompasso documental: task cita "24 processos na chave" (P11), a suíte existente usa 16 e o Developer registrou "já existia". Sem impacto funcional; esclarecer no resumo do PO.
- **[D4][Sev4]** `scripts/smoke-install.sh` clona `HEAD` (`git clone` do repo local): não exercita alterações não commitadas. Documentar (README já diz "clona o repositório local").
- **[D5][Sev4]** `excepthook` é instalado só no callback `_main` do Typer; erros antes disso (import) saem sem redação. Risco baixo.
- Nenhum Sev1/Sev2.

Obs. (Developer, desvio informado): `test_message_same_for_different_defect_kinds` substituído por 2 classes de mensagem (formato vs modo/tipo): a mensagem passa a diferenciar "formato" por design (P6); verifiquei que não vaza conteúdo nem contexto. Cabe ao Security confirmar a avaliação de oráculo.

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-QA-1]** Versão duplicada em `pyproject.toml` e `__init__.py` pode divergir do CHANGELOG → **Guardrail sugerido:** teste que compara `__version__`, `pyproject` e a primeira entrada `## [x.y.z]` do CHANGELOG · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-2]** Smoke do instalador testa só `HEAD` → **Guardrail sugerido:** opção `--worktree` (copiar a árvore atual com `git stash create`/rsync) ou aviso quando há alterações não commitadas · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-3]** Mutação do `securefs` é manual e só avisada → **Guardrail sugerido:** alvo opcional `scripts/check.sh --mutation` (ou CI noturno) que reexecuta e regrava o hash · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-4]** Redação do `excepthook` depende de segredos registrados por `runtime` → **Guardrail sugerido:** instalar `set_secrets` já no `_main` após `load_env_file` (ou padrões genéricos para URLs de webhook) com teste de sentinela · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente

## Critérios de Saída
- [x] Todos os CAs do DoD verificados individualmente (CA-1..3, 5, 7 ✅; CA-4, 6, 8 com pendências não funcionais D1/D2)
- [x] Suíte completa executada e verde (919 e 932 passed; cobertura 94,16%)
- [x] Zero defeitos Sev1/Sev2 abertos
- [x] Superfícies Sensíveis avaliadas: 🔒 Security já no fan-out (flock, persistência, segredos/chave, saída de erros); nada novo não previsto

**Veredito:** ✅ APROVADO (com Sev3/Sev4 acima; D1 e D2 devem ser fechados por Ops/compound antes de `entregue`)
