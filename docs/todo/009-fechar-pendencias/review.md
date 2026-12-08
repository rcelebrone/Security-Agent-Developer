# Review — Task 009

**Revisor:** 👑 Tech Lead · **Data:** 2026-12-08 · **Iteração:** 1/3

## Conformidade
| Dimensão | Veredito | Observação |
|---|---|---|
| Spec / DoD | ✅ | P1–P13, P17 implementados e com teste. Reexecutei `pytest --cov=cve_agent --cov-fail-under=93`: 919 passed, 94,16%; `ruff check` limpo. P14/P15/P16 (A1–A3) coerentes: P14 vira aviso no README, P15/P16 só adiadas. P18 (reverificação da 004) e as anotações de P19 em `docs/done/002` ainda não existem; são do fan-out e do join. |
| Guidelines | ✅ | TDD: testes travam comportamento (concorrência real com 2ª open-file-description, KeyboardInterrupt entre `replace` e `bak=None`, `now == exp`, matriz de errno do flock, sentinela em URL `httpx`). Guardrail AST contra `in str(exc)` tem teste do detector. Mensagens de erro fixas, sem eco de conteúdo. |
| Arquitetura / ADRs | ✅ | Sem módulo novo; exceções tipadas e `_flock_home` internos; E10 no ADR 001 cobre (i)–(v) e bate com o código. Allowlist 6/6 intacta. Nenhuma ADR nova, como previsto nas Notas do Architect. |
| Regras de negócio | ✅ | `config.py` decide por tipo (`SymlinkRefusedError`) e a mensagem ao usuário não mudou. `database.py` passa a usar `securefs.check_state_files(dfd, name)`, sem mudança de comportamento. |
| Higiene (dead code, debug, segredos) | ✅ | Sem debug nem segredo. `scripts/.securefs.sha256` bate com `sha256sum src/cve_agent/securefs.py` (b0d5cafa…). `_check_files` removido sem restos. |

## Veredito
**✅ APPROVED**

Código conforme a spec e as notas do Architect; suíte, cobertura e lint reexecutados e verdes. Os achados abaixo são Low/Info, não bloqueiam. O Security ainda precisa avaliar o flock, o excepthook e os tipos de erro (gate próprio), e o join exige os demais artefatos.

### Achados
- **[REV-009-1] Low — versão não incrementada.** `pyproject.toml` e `src/cve_agent/__init__.py` seguem em 0.2.4, enquanto o CHANGELOG já traz `[0.2.5]`. O CA-8 pede 0.2.5. É responsabilidade do Ops no fechamento; o join deve cobrar o bump antes do commit.
- **[REV-009-2] Low — duplicação de constante.** `database._SATELLITE_SUFFIXES` e `securefs._SAT` repetem `("-wal","-shm","-journal")`. `database._names` continua existindo só para `_harden_satellites`. Sugestão: expor uma constante pública em `securefs` e reutilizá-la.
- **[REV-009-3] Info — `_existing` em falha de inspeção.** `_existing` devolve o nome do backup quando o `fstatat` falha. Isso é intencional (cita na dúvida) e consistente com a E10(iii), mas não há teste dedicado para esse ramo. A mutação o cobre?
- **[REV-009-4] Info — troca de `test_message_same_for_different_defect_kinds`.** Aceitável: o invariante antigo (mensagem única) conflita com P6, e o teste novo ainda trava duas classes fixas distintas (`fmt != other`) e a ausência de "formato" em defeito de modo. A anti-enumeração entre defeitos da mesma classe permanece. Efeito: um atacante local que controla `approval.key` agora distingue "conteúdo" de "modo/tipo". O Security deve ratificar; o conteúdo não vaza.
- **[REV-009-5] Info — smoke.** `smoke-install.sh` clona o HEAD, não a working tree: mudanças não commitadas do `install.sh` não são exercitadas. Documentar, ou rodar após o commit. A evidência real de OK registrada no task.md é do HEAD anterior.
- **[REV-009-6] Info — `securefs.py` em 957 linhas.** Próximo do gatilho de 1000 linhas da dívida P15 (A2). Registrar a dívida e o gatilho em `memories/architecture.md` no compound (hoje não consta).
- **[REV-009-7] Info — `excepthook`.** Hook falho imprime só a classe (não cai no hook padrão), coerente com o Gate (edge case 3) e testado. `install_excepthook` roda no callback do Typer; erros anteriores a ele (import) saem pelo hook padrão. Aceitável.

## Ressalvas e Aceites de Risco Ativos
- nenhum

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-REV-1]** Constante de satélites SQLite duplicada (REV-009-2) → **Guardrail sugerido:** teste que importa `database` e `securefs` e exige uma única fonte (ou remoção de `_SATELLITE_SUFFIXES`) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-2]** Versão fora de sincronia entre `pyproject.toml`, `__init__.py` e CHANGELOG → **Guardrail sugerido:** teste de contrato que compara `__version__`, `pyproject` e o topo do CHANGELOG · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-3]** Hash do `securefs.py` só gera aviso e pode ficar defasado em silêncio → **Guardrail sugerido:** `check.sh --strict` (ou variável) que falha em CI quando o hash diverge · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-4]** Smoke do instalador testa o HEAD, não a working tree → **Guardrail sugerido:** opção `--worktree` (rsync/`git stash create`) ou aviso explícito sobre alterações não commitadas · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente

## Join da Verificação (preenchido pelo TL ao consolidar)
- `qa-report.md` presente com veredito APROVADO: pendente
- Evidência de execução conferida (não apenas relatada): parcial (review reexecutou pytest+cov 919 passed/94,16% e ruff; join confere o qa-report)
- `security-review.md` (Superfície Sensível tocada: persistência/segredos/tokens/entrada→saída): pendente
- Este review: ✅ APPROVED
- **Decisão:** aguardando join (cobrar bump 0.2.5 e P18/P19 antes de `aprovada-para-entrega`)
