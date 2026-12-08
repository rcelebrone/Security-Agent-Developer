# Task 009 — Fechar todas as pendências (backlog P3 da 008 + tasks 006 e 007)

**Tipo:** refactor <!-- hardening, guardrails e qualidade; 006 adiciona script de smoke -->
**Status:** 📦 entregue
**Prioridade:** P2 · **Branch:** chore/009-fechar-pendencias · **Criada:** 2026-12-08
**Retomar em:** —
**Retro:** n/a

## Demanda
Usuário (2026-12-08): "pode fechar todas pendentes, fechar o ciclo e subir na main."
Consolida: (a) backlog P3 da 008 (`docs/done/008-.../{review,security-review,qa-report}.md`), (b) task 006 (smoke do `install.sh`), (c) task 007 (re-verificação dos gates da 004 + decisão das OM-QA-1..3/OM-REV-1..2 da 002). 006 e 007 são encerradas por esta task (arquivadas como entregues, apontando para 009).

## Mandato de autonomia
Usuário pediu fechamento total; decisões abaixo são **[A#] sinalizadas no resumo final**. Push só à `main`, ff, sem force, sem deploy remoto.

## Itens e decisões
| ID | Origem | Decisão / entrega |
|---|---|---|
| P1 | SEC-041 | Mensagem "divergente" só cita backup se ele ainda existe (flag `bak` atualizada de forma atômica com o `os.replace`; teste KeyboardInterrupt entre `replace` e `bak=None`). **Implementar.** |
| P2 | SEC-042 + OM-SEC-11 | `_copy_backup` com teto de leitura (64 KiB, `FileTooLargeError`/erro fixo); teste parametrizado `fix_mode` só no home exato (`load_or_create_key_in_home`) e `_copy_backup` > 64 KiB. **Implementar.** |
| P3 | SEC-043 | Mensagem de valor legado inválido no `.env` dá a dica "remova ou corrija a linha <chave>". **Implementar.** |
| P4 | Review F2 | `database.py` deixa de duplicar `check_state_files`; usa o de `securefs`. **Implementar** sem mudar comportamento. |
| P5 | Review F3 + OM-REV-4 | Subclasses `SymlinkRefusedError`/`NotRegularError` (de `SecureFsError`) em `securefs`; `config.py` captura o tipo, não `"link simbólico" in str(exc)`; teste AST proíbe `in str(exc)`/`in str(e)` em `src/`. **Implementar.** |
| P6 | QA D2 | `approval.key` com CRLF/espaço final: mensagem fixa continua, mas diferencia o motivo "formato" sem vazar conteúdo. **Implementar.** |
| P7 | OM-QA-4 | Testes de fronteira `now == exp` em `verify_token` e `fchmod 0600` de satélite pré-existente. **Implementar.** |
| P8 | OM-QA-3 | `scripts/check.sh` roda `pytest --cov=cve_agent --cov-fail-under=93`. **Implementar.** |
| P9 | OM-REV-3 | Teste que falha se `tests/test_securefs*.py`/`test_setup_commit.py`/`test_commit_pair_invariants.py` não estiver em `TESTS` do script de mutação; `scripts/.securefs.sha256` versionado + `check.sh` avisa (não falha) "reexecute a mutação" quando o hash muda. **Implementar.** |
| P10 | OM-REV-1 + OM-QA-1 (008) | Teste de contrato README↔script (`environment_pins`): exige "versões instaladas"/"sem o projeto editável", proíbe "fixadas pelo projeto". **Implementar.** |
| P11 | OM-SEC-12 | Promover experimentos (24 processos na chave; matriz `audit-deps` com shim; varredura `splitlines`) a testes se ainda não existirem. **Implementar** (verificar antes; sem duplicar). |
| P12 | OM-SEC-8 | `sys.excepthook` na CLI aplica redação (`redact`) antes de imprimir; teste com sentinela em URL `httpx`. **Implementar.** |
| P13 | OM-SEC-10 | `fcntl.flock(LOCK_EX\|LOCK_NB)` no fd do home durante `commit_pair`; segundo setup concorrente falha com mensagem fixa. **Implementar.** |
| P14 | OM-SEC-9 | **Rejeitada nesta onda [A1]:** filtrar `.claude.json` por allowlist pode quebrar a autenticação do CLI sem contrato verificável (não há suíte com o `claude` real). Mitigação: README avisa que `.claude.json` (incl. `mcpServers`) é copiado ao perfil do sandbox. Reabrir se houver contrato de chaves. |
| P15 | OM-REV-2 (008) + OM-REV-5 | **Adiada [A2]:** converter `securefs.py` (872 linhas) em pacote é refactor grande de superfície sensível, sem ganho de segurança imediato; arriscado sem rodada própria de Security. Registrada como dívida P3 com gatilho "ao passar de 1000 linhas ou ao precisar de novo módulo do home". Allowlist continua em 6/6 (teto). |
| P16 | OM-QA-2 (008) | **Adiada [A3]:** generalizar mutação para `tokens/database/sandbox` custa ~1 task e os sobreviventes achados (M1, M2, M12) são cobertos por P7. Dívida P3. |
| P17 | 006 | `scripts/smoke-install.sh`: clona o repo local em diretório temporário, roda `install.sh --yes --repo <dummy> --notify none` com `CVE_AGENT_HOME` temporário, confere `.venv/bin/cve-agent --help`, `bash -n install.sh`, e `shellcheck` se existir (senão, aviso). Offline além do `pip install` (documentar). Fora do pytest; teste do próprio script só de `bash -n` + presença no README. **Implementar.** |
| P18 | 007/P6 | QA ∥ Security ∥ Review da task 004 re-executados em subagentes de contexto limpo; resultado anexado em `docs/done/004-gitignore-local-config/reverificacao-009.md`. **Executar no fan-out.** |
| P19 | 007/P7 + OM da 002 | OM-QA-1 (002): **aprovada/atendida** via P8 (threshold global; por módulo adiado). OM-QA-2 (002): **aprovada** → coberta por P17 (`bash -n`+shellcheck). OM-QA-3 e OM-REV-1 (002): **atendidas** por `tests/test_setup_e2e.py` (no-secret-leak) da 008. OM-REV-2 (002): **aprovada** → `tests/test_repo_ref.py` (tabela de casos de `parse_repo_ref`). Decisões registradas em `docs/done/002-setup-wizard/{qa-report,review}.md` (anexo de decisão). |

## Gate de Completude (PO)
| # | Pergunta | Resposta |
|---|---|---|
| 1 | Escopo | Dentro: P1–P19. Fora: pacote `securefs/` (P15), mutação ampliada (P16), allowlist `.claude.json` (P14), CI remoto, U1 (rotacionar webhook), deploy remoto. |
| 2 | Comportamento esperado | Cada item conforme a tabela; sem regressão: suíte, ruff, format, mypy e cobertura ≥ 93% verdes; mutação do `securefs` continua com 0 sobreviventes injustificados (reexecutar, pois `securefs.py` muda). |
| 3 | Edge cases | P13: lock é por processo/fd, liberado no `finally` e em crash (kernel); `flock` indisponível → seguir sem lock com aviso `[A4]`. P12: hook não pode vazar na própria redação (falha do hook cai no hook padrão). P17: sem rede o `pip install` falha → smoke falha com mensagem clara. |
| 4 | Dependências externas | git, python3, `.venv`; shellcheck opcional; rede para o `pip install` do smoke (documentado). Sem novas dependências Python. |
| 5 | Regras de negócio | Mensagens de erro de segurança continuam fixas e sem conteúdo de arquivo/segredo; nenhum comportamento funcional fora de P1–P13 muda. |

**Premissas assumidas:** [A1] P14 rejeitada; [A2] P15 adiada; [A3] P16 adiada; [A4] sem `flock` → aviso e segue; [A5] 006/007 encerradas por esta task.

## Notas do Architect (🏛️, 2026-12-08)
Toca Superfícies Sensíveis (persistência/segredos/tokens/entrada→saída) ⇒ sem ⚡; **Security obrigatório**. Desenho: (1) `securefs` ganha 2 exceções tipadas e um `_flock_home(dfd)` interno usado só por `commit_pair`; API pública existente não muda. (2) `excepthook` vive em `diagnostics.py` e é instalado em `main`; redige com a mesma `_redact`. (3) Sem novo módulo de produção além de nada; scripts novos em `scripts/`. (4) Nenhuma ADR nova; emenda curta E10 no ADR 001 (flock + exceções tipadas).

## DoD (Critérios de Aceite)
- [x] **CA-1** P1–P7: cada item com teste (red→green colado).
- [x] **CA-2** P8–P10: `check.sh` com cobertura ≥ 93%, teste de TESTS completo, contrato README.
- [x] **CA-3** P11–P13: testes de regressão, excepthook e flock com teste concorrente.
- [x] **CA-4** P14–P16: decisões registradas (README avisa `.claude.json`; dívida P3 em `memories/architecture.md`).
- [x] **CA-5** P17: `scripts/smoke-install.sh` roda verde localmente (evidência colada) e `bash -n` no teste.
- [x] **CA-6** P18: `reverificacao-009.md` da 004 com QA/Security/Review independentes.
- [x] **CA-7** P19: decisões das OM da 002 anexadas.
- [x] **CA-8**: `scripts/check.sh` verde; mutação do `securefs` sem sobrevivente injustificado; versão 0.2.5 + CHANGELOG; tasks 006/007 arquivadas.

## Checklist de Implementação (TL)
Fan-out de implementação: 3 grupos disjuntos, onda única.

### Grupo G1 — core do home · arquivos: `src/cve_agent/securefs.py`, `src/cve_agent/database.py`, `src/cve_agent/config.py`, `src/cve_agent/setup_wizard.py` (só P3), `tests/test_securefs*.py`, `tests/test_setup_commit.py`, `tests/test_commit_pair_invariants.py`, `tests/test_database.py`, `tests/test_config.py`, `tests/test_setup_wizard.py`, `tests/test_securefs_guardrail.py`, `tests/test_repo_ref.py` (novo), `docs/adr/001-*.md` (emenda E10) · depende de: —
- [x] **T001** P1, P2, P3, P4, P5, P6, P11 (partes de securefs/setup), P13, P19 (`test_repo_ref.py`), fchmod de satélite (P7b). TDD: red colado por item.
### Grupo G2 — tokens/CLI · arquivos: `src/cve_agent/diagnostics.py`, `src/cve_agent/main.py`, `tests/test_approvals.py`, `tests/test_diagnostics.py`, `tests/test_approval_key.py`, `tests/test_cli.py` · depende de: —
- [x] **T002** P7a (`now == exp`), P12 (excepthook + sentinela), P11 (24 processos na chave se ausente).
### Grupo G3 — tooling/docs/smoke · arquivos: `scripts/check.sh`, `scripts/smoke-install.sh` (novo), `scripts/.securefs.sha256` (novo), `scripts/mutation-securefs.py` (só `TESTS`), `tests/test_readme.py`, `tests/test_audit_deps.py`, `tests/test_mutation_tests_list.py` (novo), `tests/test_smoke_install.py` (novo), `README.md`, `CHANGELOG.md` · depende de: —
- [x] **T003** P8, P9, P10, P11 (matriz audit-deps), P14 (aviso README), P17.
### Join (Developer principal)
- [x] **J1** suíte completa + `scripts/check.sh` + mutação do `securefs` + execução real do `scripts/smoke-install.sh`; preencher Evidências/Arquivos Alterados; Status `em-verificacao`.

### Gates
- [x] QA aprovado (`qa-report.md`)
- [x] Security liberado (`security-review.md`: flock, excepthook, tipos de erro, `_copy_backup`, chave)
- [x] Review aprovado (`review.md`)
- [x] Entrega fechada + DoD validado pelo PO

## Riscos Aceitos
Nenhum.

## Evidências
Join J1 (2026-12-08): `scripts/check.sh` rc=0 → ruff ok · format ok · mypy ok · `918 passed` · cobertura 94,11% (limiar 93% agora no check.sh). Mutação `securefs` 190 mutantes: 181 mortos, 3 timeouts, 6 justificados, 0 injustificados (1 sobrevivente inicial `_flock_home` unlock matado por `test_p13_unlock_oserror_is_ignored`). `scripts/smoke-install.sh` real → `smoke-install: OK` (shellcheck ausente: só `bash -n`). Red/green por grupo nos relatórios dos subagentes (G1: 19 failed→571 passed; G2: 3 failed→62 passed; G3: 8 failed→18 passed). Desvios: G1 trocou `test_message_same_for_different_defect_kinds` por 2 classes de mensagem (formato × modo/tipo) — Security deve avaliar; G2 hook falho imprime só classe (não cai no hook padrão, para não vazar); P11 já existia (16 processos, matriz audit-deps, splitlines).

## Arquivos Alterados
src/cve_agent/{securefs,database,config,setup_wizard,diagnostics,main}.py; scripts/{check.sh,smoke-install.sh (novo),.securefs.sha256 (novo)}; tests/ (novos: test_repo_ref, test_mutation_tests_list, test_smoke_install; alterados: commit_pair_invariants, securefs, securefs_key, securefs_guardrail, database, config, setup_wizard, approvals, diagnostics); README.md, CHANGELOG.md (entrada 0.2.5), ADR 001 (E10). pyproject.toml inalterado.

## Log
- 2026-12-08 — PO: (intake) → em-refinamento → spec-aprovada — Gate escrito; backlog consolidado de 006/007/008.
- 2026-12-08 — Architect: spec-aprovada → spec-aprovada — notas escritas (sem ⚡: toca Superfície Sensível).
- 2026-12-08 — Tech Lead: spec-aprovada → planejada — checklist T001–T003 + J1 (3 grupos, 1 onda).
- 2026-12-08 — Developer: planejada → em-verificacao — join J1: check.sh verde (918 passed, 94%), mutação 0 injustificados, smoke OK.
- 2026-12-08 — Tech Lead: em-verificacao → aprovada-para-entrega — join: QA ✅ (It. 1/3), Security ✅ (It. 1/3; SEC-044..046 Low), Review ✅ APPROVED (It. 1/3). Delta pós-gates: P18 revelou SEC-004-R1 (High, backups do securefs fora do .gitignore) → corrigido (.gitignore + testes, red 13→green 24) e demais Medium baratos; SEC-045 (README `.claude.json`) corrigido + teste `--strict-mcp-config`; D1 QA (bump 0.2.5) feito pelo Ops. P18 anexado: `docs/done/004-.../reverificacao-009{,-security}.md`; P19 anexado em `docs/done/002-.../{qa-report,review}.md`.
- 2026-12-08 — Ops: aprovada-para-entrega — ciclo local: 0.2.5, CHANGELOG, commit. Gate [S] por mandato de autonomia; sem deploy remoto.
- 2026-12-08 — PO: aprovada-para-entrega → entregue — DoD CA-1..CA-8 [x]. Tasks 006 e 007 encerradas por esta task (A5). Premissas A1..A5 sinalizadas ao usuário.
- 2026-12-08 — Tech Lead: entregue → entregue — compound: nó home-secure-io + dívida P3 em architecture.md; 009, 006 e 007 arquivadas em docs/done/.
