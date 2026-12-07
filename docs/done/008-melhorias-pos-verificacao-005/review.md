# Review — Task 008

**Revisor:** 👑 Tech Lead (contexto limpo, revisor independente) · **Data:** 2026-12-07 · **Iteração:** 1/3

## Método e evidência própria do revisor
- Diff não commitado vs `main` (28 arquivos modificados + 14 novos), leitura integral de `securefs.py` (872 linhas, 571 stmts), `database.py`, `config.py`, `main.py`, `runtime.py`, `sandbox.py`, `approvals/{tokens,server}.py`, `diagnostics.py`, diff do `setup_wizard.py`, `scripts/{check.sh,audit-deps.sh,audit_report.py,mutation-securefs.py}`, ADR 001 (rev. 3 emendada), README, guardrail AST e amostras dos testes (e2e, mutation-kills, approval_key).
- `scripts/check.sh` executado por mim: ruff check ✅ · `ruff format --check` ✅ · `mypy src` ✅ · pytest **841 passed** (exit 0).
- `pytest --cov=cve_agent`: TOTAL **94%** (baseline 93%); `securefs.py` 98%, `database.py` 92%, `sandbox.py` 89%. `sha256(securefs.py)` = `ee9f2394d5df083d…`, idêntico ao registrado na mutação (a execução completa de ~4 min NÃO foi refeita; `--self-check` rodei: "mutante trivial morto; baseline verde"). `pyproject.toml` sem alteração.

## Conformidade
| Dimensão | Veredito | Observação |
|---|---|---|
| Spec / DoD (CA-1..CA-17) | ✅ | Todos os itens I1–I16 e T001–T035 têm entrega correspondente no diff; nada fora do escopo (o `_close_http_sync` e o `_fail_closed` do servidor vêm de E9/E1). Ressalvas de registro: F4, F5. |
| Guidelines | ✅ | TDD declarado, sem `assert True`/xfail; 1 skip legítimo (pip_audit real instalado). Gate único `check.sh` verde. |
| Arquitetura / ADRs | ✅ | Implementação confere com D14–D20 + E1–E9 (laço EEXIST ≤3, regex hex, `KeyFileError` fora de `except`, `harden_parent` só em main/runtime/setup, fase por `fstatat`, `remove_if_same`, `BAK_PREFIX`). Ressalvas de manutenibilidade: F2, F3. |
| Regras de negócio | ✅ | Tokens HMAC de uso único/decisão atômica intactos; `approval.key` fail-closed conforme [A1]/[A12]. |
| Higiene (dead code, debug, segredos) | ✅ | Sem segredo/sentinela fora de testes; `assert` morto removido; `write_env_file` mantido por [A3] (docstring + teste de caracterização). |

## Achados (nenhum Critical/High/Medium; 0 bloqueantes)
| ID | Sev. | Local | Achado | Ação |
|---|---|---|---|---|
| F1 | Low (P2) | `README.md:143` | Texto diz "pins do ambiente (as versões fixadas pelo projeto, não o que estiver instalado por acaso)". É **impreciso**: `audit_report.py pins` congela o que está **instalado** (`importlib.metadata`), exatamente o contrário de "fixadas pelo projeto" (o ADR D13-nota descreve corretamente). `tests/test_readme.py` só checa a ausência da string "ambiente instalado" (teste de espelho, não de significado). | Reescrever: "sobre as versões instaladas no venv (congeladas sem o projeto editável)". Não bloqueia a entrega; pode ser feito no commit do Ops ou como P2 da próxima task. |
| F2 | Low (P3) | `database.py:70-102` × `securefs.py:281` | Lógica duplicada: `_names/_check_files` repete `securefs.check_state_files`/`STATE_FILES` (mesma regra, mensagens diferentes) e `_harden_satellites` faz `os.open` fora de `securefs`, consumindo 1 das 6 vagas da allowlist (agora **6/6, zero folga**). | Mover `harden_state_files(dfd, name)` e a checagem para `securefs`; remove a entrada (a) da allowlist. |
| F3 | Low (P3) | `config.py:192` | Detecção de symlink por `"link simbólico" in str(exc)`: acoplamento frágil a texto de mensagem do `securefs` (reformular a mensagem muda silenciosamente o erro de [A16], embora haja teste). | Subclasse `SymlinkRefusedError(SecureFsError)` levantada por `secure_read` no ELOOP. |
| F4 | Low (P3, processo) | `task.md § Arquivos Alterados` (vazio) e § Evidências | A tabela de Arquivos Alterados está vazia (exigida pelo T035/join) e os "reds" aparecem só como contagens (`N failed`), não como saída colada. Verde reproduzido por mim, então não afeta o gate. | Developer preencher a tabela antes do join; Ops/PO cientes. |
| F5 | Low (P3, doc) | `README.md:43-48` | Comportamentos visíveis só parcialmente documentados: (i) README diz "symlink em `approval.key` é recusado", mas não que **qualquer `approval.key` inválida (vazia/curta/frouxa/dono) é fatal** e como rotacionar (ADR D15/E1); (ii) `.env` **legado** com valor vazio, `\t` ou separador faz o **merge falhar** (`setup_wizard.py:157`, erro cita só a chave) — não documentado; (iii) `CVE_AGENT_DEBUG=1` aparece como `arquivo:linha:função`, formato real é `arquivo:linha em função`; (iv) skip+aviso da cópia de credenciais do sandbox [A5/A15] e `fchmod 0700` do home em runtime [A10/A11] ausentes; (v) `scripts/mutation-securefs.py` não é citado no README. `\t`/Unicode, home de outro uid, `config.yaml` symlinkado, `CVE_AGENT_HOME` vazio e retenção do backup **estão** documentados. O CHANGELOG 0.2.4 é do Ops (não é achado) e deve cobrir (i)–(iv) em "Changed/Security". | Incluir no CHANGELOG 0.2.4 e, se couber, 3 linhas no README. |
| F6 | Info | `sandbox.py:97` | `except (SecureFsError, OSError)` rebaixa qualquer falha de I/O (ex.: ENOSPC) a "recusada" no aviso. Aceitável por [A5]. | Nenhuma. |
| F7 | Info | `setup_wizard.py` (try do commit) | O `_say` de sucesso dentro do `try` do commit significaria remover o `state.db` "criado por mim" se a impressão falhasse após commit bem-sucedido (DB vazio recriável). Improvável e inofensivo. | Nenhuma. |

## Pontos de atenção solicitados
- **(a) `_harden_satellites` na allowlist:** **aceito**. `os.open(n, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, dir_fd=dfd)` é relativo a fd já validado, com `fstat` (`S_ISREG`+uid) e `fchmod` por fd — equivalente em garantias às primitivas do `securefs`; o motivo registrado é verdadeiro. Débito de manutenção em F2.
- **(b) Guardrail como defesa em profundidade:** bem declarado (docstring + ADR E8) e não vendido como controle; cobre aliases, `getattr`, `sqlite3.connect`, varre todo `src`, allowlist por `ast.unparse` + contagem, entradas obsoletas falham, `KNOWN_DEBT == ()` testado. Fraqueza: teto 6 saturado (F2).
- **(c) `write_env_file` sem uso em produção:** coerente com [A3]; documentado e testado; sem ação.
- **(d) Scripts:** `check.sh` robusto (`set -euo pipefail`, `cd` raiz, `$PYTHON`→`.venv`→`python3`; nit: um `PYTHON` relativo é resolvido depois do `cd`). `audit-deps.sh`: hermético (`-I`, `command -v` ⇒ 3, `mktemp -d`+`trap`, cache descartável, JSON fail-closed, exit 0/1/2/3/4 testados com shim), `audit_report.py` estrito (NaN, >5 MiB, pin ausente, `skip_reason`). `mutation-securefs.py`: usa `sys.executable`, cópia temporária + verificação de que o import resolve para a cópia, restaura/valida hash do original, self-check OK; risco: lista `TESTS` fixa (novo arquivo de teste do securefs fica fora da mutação silenciosamente) e rodar só manual (OM-REV-3).
- **(e) Efeitos visíveis ao usuário:** documentados: `\t`/Unicode, home de outro uid, symlink (`config.yaml`/home/`approval.key`), `CVE_AGENT_HOME` vazio, backup retido, `CVE_AGENT_DEBUG=1`, `check.sh`. **Faltam:** `approval.key` inválida fatal + rotação, `.env` legado vazio/`\t` falhando no merge, sandbox skip, formato do debug → F5 (CHANGELOG/README).
- **(f) Premissas A5..A16:** refletidas — A5/A15 (`copy_regular_file`+limites+warning nomeando arquivo), A6 (link indisponível fatal com procedimento manual), A7/A10/A11 (`fchmod` só no home exato, `harden_parent` fora do servidor), A8 (`BAK_PREFIX`), A9 (`write_atomic` 0600 em `init`/`add-repo`), A12 (`require_owner`), A13 (`_value_ok`+`_BAD_VALUE`), A14 (teto 180 d), A16 (recusa de symlink em init/add-repo/load_raw).

## Qualidade dos testes
- TDD plausível e asserts significativos: e2e com subprocess real (injeção por `sitecustomize` e dump do `os.environ`), concorrência real (16 processos `fork` + barreira, leitor em laço), contagem de fds (`/proc/self/fd`), invariantes de `commit_pair` parametrizadas (KI nas fases a–e), hash do alvo do symlink, FIFO com timeout.
- Ressalvas: `test_securefs_mutation_kills.py` (42 testes) é desenhado a partir dos mutantes, com monkeypatch de `os.*`/`fchmod` para isolar cada operador — mata mutantes reais, mas é acoplado à forma do código (refatorar o `securefs` exigirá reescrevê-los); `test_readme.py` é de strings-chave (espelho, F1). Complexidade do `securefs.py` (872 linhas, 6 responsabilidades) é coesa e testada a 98%, porém no limite do razoável (OM-REV-2). A bateria de mutação (59→0 sobreviventes injustificados, 6 equivalentes justificados) é proporcional ao risco do módulo.

## Veredito
**✅ APPROVED**
Código conforme ao DoD, ao ADR 001 rev. 3 emendada e às memórias; gate determinístico verde (841 passed, 94%, ruff/format/mypy), sem achado Critical/High/Medium. Os achados F1–F5 são Low/Info (documentação e manutenibilidade), não bloqueiam; F1 e F5 devem ser absorvidos na entrega (README/CHANGELOG 0.2.4). Pré-condições do join (qa-report.md aprovado com evidência real; security-review.md com SEC-018..039 ✅) **não foram avaliadas neste review**.

## Ressalvas e Aceites de Risco Ativos
- nenhum (task.md § Riscos Aceitos: nenhum; o `security-review.md` ainda é do gate Security, não consolidado aqui).

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-REV-1]** README descreve comportamento de `audit-deps` de forma imprecisa e o teste só espelha string → **Guardrail sugerido:** teste que compara `README` com o contrato do script (ex.: asserta "congeladas sem o projeto editável"/"versões instaladas" e proíbe "fixadas pelo projeto") + checklist de CHANGELOG com os efeitos visíveis (approval.key fatal, merge de `.env` legado) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-2]** `securefs.py` com 872 linhas concentra dirs, leitura/escrita, estado SQLite, chave, cópia e commit/rollback; e `database` duplica `check_state_files` → **Guardrail sugerido:** converter em pacote `securefs/` (`dirs`, `io`, `state`, `key`, `commit`) com reexport; teste AST de teto de linhas por módulo (ex.: ≤ 500) e teste que proíba `os.open(..., dir_fd=` fora de `securefs/` (elimina a allowlist de `database`) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-3]** `mutation-securefs.py` com lista `TESTS` manual e execução só manual (~4 min) → **Guardrail sugerido:** teste rápido que falha se existir `tests/test_securefs*.py`/`test_setup_commit.py`/`test_commit_pair_invariants.py` fora de `TESTS`, e hash de `securefs.py` registrado num arquivo versionado que o `check.sh` compara (avisa "reexecute a mutação" quando muda) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-4]** Erros tipados em vez de casamento de texto (`"link simbólico" in str(exc)`) → **Guardrail sugerido:** regra de linter/AST (ex.: teste que proíbe `in str(exc)` em `src/`) e subclasses `SymlinkRefusedError`/`NotRegularError` em `securefs` · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-5]** Allowlist do guardrail saturada (6/6) → **Guardrail sugerido:** reduzir para ≤ 4 após OM-REV-2 e manter o teto como verificação de regressão · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente

## Join da Verificação (preenchido pelo TL ao consolidar)
<!-- Pré-condição de entrega: sem evidência real de teste é PROIBIDO definir aprovada-para-entrega. -->
- `qa-report.md` presente com veredito APROVADO: (pendente — a consolidar no join)
- Evidência de execução conferida (não apenas relatada): (review) ✅ `scripts/check.sh` exit 0, 841 passed, cobertura 94% reproduzidos pelo revisor; qa-report a conferir no join
- `security-review.md` (Superfície Sensível tocada): (pendente — a consolidar no join)
- Este review: ✅ APPROVED
- **Decisão:** (pendente — do join do TL)
