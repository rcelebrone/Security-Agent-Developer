# Review — Task 005

**Revisor:** 👑 Tech Lead (revisor independente, contexto limpo) · **Data:** 2026-12-04 · **Iteração:** 1/3

**Escopo revisado:** working tree não commitado da branch `fix/005-hardening-setup-readme` vs `main` (6 arquivos rastreados + novos: `securefs.py`, `scripts/`, `.pip-audit-ignore`, 8 arquivos de teste, `docs/adr/`).
**Verificação própria (reexecutada por mim):** `.venv/bin/ruff check .` → All checks passed · `.venv/bin/mypy src` → Success, 49 files · `.venv/bin/python -m pytest -q` → **410 passed** · `ruff format --check .` → só `tests/test_gitignore.py` (pré-existente, task 004; não imputável a esta task).

## Conformidade
| Dimensão | Veredito | Observação |
|---|---|---|
| Spec / DoD | ✅ | CA-1..CA-5, CA-8, CA-9, CA-11, CA-12 atendidos e cobertos por testes verdes. CA-7/CA-13 dependem do Security (re-auditoria SEC-001..012 e execução real do `pip-audit`) e CA-6 do QA — fora deste gate. Nada fora do escopo; nada faltando do checklist T001–T019. |
| Guidelines | ✅ | `from __future__ import annotations`, subprocessos por argv via `run_cmd`, erros sem segredo, leitura de segredo por fd com `S_ISREG`+dono+`O_NOFOLLOW|O_NONBLOCK` (agora também 0600 no loader via `forbid_mode_bits`). Lint/tipos verdes. |
| Arquitetura / ADRs | ✅ | D1..D13 implementados conforme ADR rev. 2 (ver "Conformidade com o ADR"). `securefs` só stdlib e sem ciclo de import; `SetupError ⊂ SecureFsError` é solução coerente. Ressalva R1 (dívida de memória incompleta). |
| Regras de negócio | ✅ | Segredos só em `.env` 0600, `config.yaml` só com `${VAR}`, overlay fora de `os.environ`, `repo.git.git` recusado (decisão do usuário), symlink recusado (decisão do usuário). |
| Higiene (dead code, debug, segredos) | ✅ | Sem debug/segredos. Pequenas sobras: `assert failure is not None` inócuo (F3), `write_env_file` sem uso em produção (OM-REV-5). |

### Conformidade com o ADR (D1..D13) e desvios declarados
- **D1/D2** `open_home`: `abspath` sem `realpath`, `O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC`, `fstat` no fd (dir + dono), `fchmod 0700` + aviso só no home do uid, `open_dir_plain` sem fchmod/dono e reaproveitando o fd do home. `require_dir_fd` fail-closed. ✅
- **D3/D4** loader e `secure_read` (64 KiB, UTF-8 estrito, `UnicodeDecodeError` separado de `OSError`, avisos sem `str(exc)`, home symlink → `[]` + aviso fixo, sem `fchmod`). ✅
- **D5** `create_tmp` com `O_EXCL|O_NOFOLLOW`, `fchmod 0600`, `fsync` antes do `replace`, `finally` em `BaseException`, órfãos > 1 h. ✅
- **D6** `commit_pair`: rollback por hardlink com conferência `st_dev/st_ino` + fallback por cópia 0600, hook `before_commit` (Database no prepare), rollback só com `replace/unlink` de nomes existentes, falha de rollback → mensagem fixa `from None`. ✅ (ver F1)
- **D7** Typer `pretty_exceptions_enable=False` + `show_locals=False`; `run_wizard` converte `SecureFsError` (mensagem fixa redigida) e `Exception` (classe/errno) fora dos handlers (sem `__context__`); `KeyboardInterrupt/Abort/Exit` propagam. ✅
- **D8** `repos/` por `open_child_dir`, `dest` por `fstatat`, colisão por `origin`, `state.db*` por `fstatat` sem seguir. ✅
- **D9** `_secret` só no overlay; `_proc_env()` aplicado em todo `run`/`run_cmd` do setup (`check_prereqs`, clone, `get-url`, `symbolic-ref`, `branch`). ✅
- **D10** `parse_repo_ref`: remove um `.git`, recusa duplo e `.`/`..`. ✅
- **D11** guardrail AST com `HOME_MODULES`/`KNOWN_DEBT`/`EXEMPT`/allowlist de 2 entradas. ✅ com ressalvas (F4, OM-REV-3).
- **D12** teste AST do Typer percorre todo `src/`, prova que o detector falha em fonte sintética. ✅
- **D13** `pip-audit` no extra `dev`; runtime inalterado (teste compara com baseline). ✅ com desvio (a).

**(a) `pip-audit` sobre pins do ambiente sem o projeto — ACEITO.** O motivo é real (`--strict` falha com dist editável) e o wrapper continua fail-closed (exit 1/2/3/4), audita todas as distribuições instaladas (transitivas incluídas) e exclui apenas o próprio `cve-agent`. Efeito colateral: audita o que está instalado no ambiente, não o que `install.sh` resolveria para um usuário final; adequado para trava de desenvolvimento. Exige corrigir o texto do README (F2) e o rótulo do exit code (F5).
**(b) Acréscimos do G6 em `securefs.py` fora da lista — ACEITO.** `InsecureModeError`, `forbid_mode_bits` e `open_child_dir` são aditivos, necessários ao ADR (D8a e eliminação do TOCTOU `fstatat`+`open` no `.env`), cobertos em `tests/test_setup_commit.py`/`test_securefs.py` e sem alterar a API anterior. Apenas deveria constar na § Arquivos Alterados como já consta.
**(c) `HOME_MODULES` com 1 módulo e `KNOWN_DEBT` com 5 — ACEITO.** Honesto e fail-safe: o teste `test_modulos_que_tocam_o_home_estao_classificados` obriga a classificar módulo novo que toque o home. Escopo é exatamente o do ADR D11 ("só módulos listados"). Mas a dívida real precisa estar na memória (R1).
**(d) Home criado cedo no wizard — ACEITO.** Necessário para falhar cedo em symlink (CA-2); custo (home 0700 vazio após recusa posterior) é inofensivo e documentado.

## Achados
Severidades: Critical/High/Medium bloqueiam; Low/Info não.

| ID | Sev | Local | Achado |
|---|---|---|---|
| F1 | Low | `src/cve_agent/securefs.py:468-475` | Janela residual em `commit_pair`: um `KeyboardInterrupt` entre o `os.replace` do `.env` (linha 469) e a atribuição `tmp_env = None`/entrada no `try` do 2º replace deixa o `.env` novo sem rollback (o `bak` é removido no `finally`). O 1º `except OSError` também não cobre `BaseException`. Janela de microssegundos, consistente com o resíduo "kill entre dois `replace`" já aceito no ADR; registrar no nó de memória, sem bloquear. |
| F2 | Low | `README.md:137` | Texto diz "`pip-audit --strict` sobre o ambiente instalado", mas o wrapper audita pins congelados sem o projeto (`--no-deps --disable-pip -r`). Ajustar a frase para refletir o desvio (a) (exatidão docs vs código). |
| F3 | Low | `src/cve_agent/setup_wizard.py:345` | `assert failure is not None` é sempre verdadeiro (`failure` inicia em `""`) e some com `-O`; código morto. Remover, ou inicializar `failure: str \| None = None` e tratá-lo de fato. |
| F4 | Low | `tests/test_securefs_guardrail.py:48` | `_ATTR_ALWAYS` não cobre chamadas por atributo `Path(...).replace/rename/open/mkdir/unlink/touch/symlink_to` (só `os.`/`io.` para replace/rename/open), e a allowlist é por (módulo, função, tipo), não por linha: nova `read_text` dentro de `detect_test_command`/`_read_base` passaria. Cobre a lista literal do T018 mas deixa lacunas conhecidas no guardrail. |
| F5 | Low | `scripts/audit-deps.sh:46` | Classificação de falha por `grep -qi "known vulnerabilit"`: a saída "No known vulnerabilities found" casa com o padrão, então um `--strict` que falha por dependência pulada/erro de índice pode ser rotulado exit 1 ("vulnerabilidades") em vez de 4. Continua fail-closed; só o diagnóstico engana. Também: `py="${PYTHON:-python3}"` pode apontar para um interpretador diferente do ambiente do `pip-audit` se o venv não estiver ativado. |
| F6 | Low | `tests/test_setup_errors.py:235` | `test_cli_unexpected_error_without_wizard_catch_does_not_show_locals` só repete `assert app.pretty_exceptions_*` (já em `test_typer_ast.py`); o nome promete um teste de traceback que não existe. Renomear ou remover. (A cobertura real está em `test_cli_failure_output_and_traceback_have_no_sentinel_or_locals`.) |
| F7 | Info | `src/cve_agent/setup_wizard.py:605-606` | A 2ª camada `except Exception` mascara bugs de programação (`TypeError`, `AttributeError`) como "falha ao gravar/ler a configuração (<Classe>)". É a decisão D7 (só classe/errno), com a classe visível; aceito, mas dificulta diagnóstico. Ver OM-REV-4. |

**Qualidade dos testes.** 410 verdes. Pontos fortes: sentinela de segredo checada em `str`, `repr`, `format_exception` (incl. `__cause__/__context__`) e `capsys`; teste de rollback com falha injetada em `os.replace`, `Database` e rollback; `KeyboardInterrupt` no commit; troca por symlink; FIFO sem travar; `umask 000`; guardrail com 15 violações sintéticas e prova de que a allowlist vazia faz o módulo real falhar. G2/G5 sem red comprovado: o conteúdo é trivial (G2: 3 asserts de string; G5: `parse_repo_ref` coberto por 88 testes parametrizados que travam a regra do `.git`), risco baixo. T016/T017 só por mutação (`str(exc)` e `os.environ` → 8 e 6 falhas respectivamente): evidência suficiente de que os testes discriminam; aceito como ressalva de processo. Mocks: `os.replace` global e `fake run_cmd` não escondem bug (o `env` é capturado e afirmado por argv, inclusive no `get-url`); o teste de ambiente real do `sender` usa `typer.prompt/confirm` monkeypatched, aceitável.

## Veredito
**✅ APPROVED** (com ressalvas Low/Info e uma pendência de memória, R1).
O diff implementa fielmente o ADR 001 rev. 2, os desvios (a)–(d) são justificados, não há Critical/High/Medium, e lint, tipos e a suíte completa foram reexecutados verdes. A aprovação vale só para este gate: o join depende de `qa-report.md` com evidência real e `security-review.md` (SEC-001..012, ambiente dos subprocessos, CA-13) sem Critical/High abertos.

## Ressalvas e Aceites de Risco Ativos
- **R1 (antes do arquivamento/compound):** `src/cve_agent/approvals/tokens.py:14-26` lê/cria o segredo HMAC `approval.key` no home por caminho (mesma classe SEC-001/002/003). Consta em `KNOWN_DEBT` e no task.md § Decisões ("decisão pendente do usuário"), mas **não** na linha de dívida de `memories/architecture.md` (que lista só `config.load_raw`, `Database/state.db`, `init`). O join deve registrar a decisão do usuário (migrar nesta task / nova task / dívida) e atualizar essa linha.
- **R2:** F1..F6 (Low) a critério do join: corrigir F2/F3/F6 (triviais) na devolução ao Developer só se houver outra rodada por QA/Security; caso contrário, registrar como aceites Low.
- Aceites de risco Critical/High: nenhum registrado (SEC-007 mitigado, não aceito).

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-REV-1]** Migrar `approvals/tokens.py` (segredo HMAC), `config.load_raw`, `Database`/`state.db` e `init` para `securefs` e mover cada um de `KNOWN_DEBT` para `HOME_MODULES`. → **Guardrail sugerido:** nova task; o teste `test_securefs_guardrail.py` passa a falhar se `KNOWN_DEBT` crescer (ex.: `assert len(KNOWN_DEBT) <= 5` e remoção item a item). · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-2]** `scripts/audit-deps.sh`: distinguir "vulnerável" de "falha de auditoria" pelo exit code/saída JSON do `pip-audit` (`--format json`) em vez de `grep`, e fixar o interpretador via `pip-audit` do mesmo venv (`python -m pip_audit`). → **Guardrail sugerido:** teste do wrapper com `pip-audit` falso no `PATH` (offline) cobrindo exits 1 e 4. · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-REV-3]** Endurecer o detector D11: cobrir atributos `replace/rename/open/mkdir/unlink/touch/symlink_to` de `Path` e tornar a allowlist por linha/hash do trecho. → **Guardrail sugerido:** ampliar `_ATTR_ALWAYS` + casos sintéticos no `test_securefs_guardrail.py`. · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-REV-4]** Variável opcional `CVE_AGENT_DEBUG=1` (apenas classe + `traceback` sem `locals`, nunca `str(exc)`) para diagnosticar a camada genérica D7 sem vazar segredo. → **Guardrail sugerido:** reaproveitar o sentinela de `test_setup_errors.py` com a flag ligada. · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-REV-5]** `write_env_file` não é usado em produção (só em testes); decidir manter como API pública ou removê-lo. → **Guardrail sugerido:** `vulture`/teste de símbolos não referenciados em `src/` no CI local. · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-REV-6]** `ruff format --check .` falha só por `tests/test_gitignore.py` (task 004) e mascara regressões de formatação futuras; formatar esse arquivo em task própria para o gate sintático ficar verde. → **Guardrail sugerido:** `ruff format --check .` exigido no `linter-enforcer`. · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente

## Join da Verificação (preenchido pelo TL ao consolidar)
- `qa-report.md` presente com veredito APROVADO: ✅ (410 passed reexecutado pelo QA; consolidado pelo join TL em 2026-12-04)
- Evidência de execução conferida (não apenas relatada): ✅ para este review (suíte 410 passed, ruff, mypy reexecutados por mim); QA ✅ (reexecutado independentemente pelo QA: 410 passed)
- `security-review.md` (Superfície Sensível tocada: segredos/persistência): ✅ LIBERADO (re-auditoria Iteração 2/3, SEC-001..012 ✅, 0 Critical/0 High; SEC-013 Medium pré-existente → task 008)
- Este review: ✅ APPROVED
- **Decisão (join TL, 2026-12-04):** ✅ `aprovada-para-entrega`. R1 atendida: dívida do `approval.key` registrada em `memories/architecture.md` (task 008).
