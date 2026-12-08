# Review — Task 002

**Revisor:** 👑 Tech Lead · **Data:** 2026-12-04 · **Iteração:** 2/3 (delta; histórico da 1/3 abaixo)

## Re-review do Delta (Iteração 2/3)
Evidência própria: `pytest tests/test_setup_wizard.py` → 41 passed; `ruff check src tests` → All checks passed; `mypy src` → no issues (48 files).

| Achado | Status | Verificação |
|---|---|---|
| RV-1 | ✅ Resolvido | `_validate` usa `exc.errors(include_input=False)` + `from None`; `run_wizard` passa todo `SetupError` por `_redact` (Redactor sobre env da allowlist); erro do envio de teste exibido via `escape(_redact(err))`. Testes: `test_validate_error_has_no_input_value`, `test_setup_error_message_is_redacted` (sentinela ausente do output, `***` presente). |
| RV-2 | ✅ Resolvido | Sondagem real: `org/repo.git`, URL `.git`, SSH `.git` → `repo='repo'`; `org/.git` rejeitado. Efetivo pela regex lazy `({_NAME}?)` (`*?`) + `(?:\.git)?` — não por `removesuffix` como sugerido, mas correto. Teste: `test_parse_repo_ref_short_strips_dot_git`. |
| RV-3 | ✅ Resolvido | `allow_unrestricted_cli` sempre removido antes de reaplicar; `api_provider` removido no ramo cli; `model` removido ao sair de `api`. Teste: `test_setup_switching_driver_resets_relaxations` (gemini → claude volta a `False`). |
| RV-4 | ✅ Resolvido | `_secret` pergunta "Reaproveitar?" (interativo) e permite trocar; `--yes` reaproveita. Teste: `test_setup_can_replace_existing_secret` (novo valor gravado no .env). |
| Delta extra (SEC-001/002, D1, D2) | ✅ Sem regressão | `load_env_file` com `O_NOFOLLOW` + fstat (dono/0077) coberto por teste; `_SAFE_BRANCH` + `..` coberto (`--upload-pack=x` rejeitado); `_send_test` filtra por `kind` (teste dedicado); `install.sh` trata venv parcial (`rm -rf .venv` + ensurepip/uv). |

Regressões novas: nenhuma bloqueante. Notas não bloqueantes:
- **RV-7 [Info]** `tests/test_setup_wizard.py` (`test_setup_switching_driver_resets_relaxations`): atribuição morta de `second` (primeira definição sobrescrita imediatamente). Limpeza cosmética.
- **RV-8 [Info]** `parse_repo_ref("org/repo.git.git")` → `repo.git` (aceito, inofensivo; nome validado por `_NAME`, sem path traversal).
- RV-5/RV-6 permanecem informativos, sem ação.

## Conformidade
| Dimensão | Veredito | Observação |
|---|---|---|
| Spec / DoD | ❌ | CA-1..CA-9 atendidos no código; falha na NFR/Notas do Architect (2): "erros passam por `Redactor`" não foi implementado (RV-1). Bug de parsing em RV-2. |
| Guidelines | ✅ | `from __future__`, subprocessos via `cve_agent.proc` (argv, sem shell), ruff/mypy limpos segundo as evidências. |
| Arquitetura / ADRs | ✅ | Sem dependência/componente novo; reuso de `config`, `notifications.factory`, `proc`. |
| Regras de negócio | ✅ | Default `notify_only`; `auto_pr` exige confirmação (interativo) ou flag explícita (`--yes`); sandbox `none` só por opt-out consciente. |
| Higiene (dead code, debug, segredos) | ❌ | Risco de eco de segredo em mensagens de erro (RV-1). Sem debug/dead code relevante. |

## Achados (devolução consolidada)
- **RV-1 [Médio — obrigatório]** `src/cve_agent/setup_wizard.py:368` (`_validate`) e `:308` (`_send_test`) / `:537`: a mensagem de `ValidationError` do pydantic inclui `input_value` já expandido com `os.environ` (pode conter URL de webhook, token do Telegram ou chave de API) e é propagada via `SetupError` → `_fail` (`main.py` `setup`). `str(exc)` de `NotificationError` no teste de envio também é impresso sem redação. Nota do Architect (2) e NFR exigem redação em qualquer eco/erro, e guidelines proíbem logar URLs/tokens. `Redactor` não é importado em nenhum ponto do módulo. Correção: não incluir `str(exc)` do pydantic (listar apenas `loc` + `msg`, sem `input`) e passar o erro do envio de teste por `Redactor` (registrando os valores de `secrets`/`os.environ` conhecidos). Adicionar teste: URL/token ausente de stdout/stderr quando a validação falha.
- **RV-2 [Baixo — obrigatório]** `src/cve_agent/setup_wizard.py:68` (`_GH_SHORT`): `org/repo.git` resulta em `repo='repo.git'` (verificado), gerando `gh repo clone org/repo.git` e destino `org-repo.git`; as outras formas (URL/SSH) tratam `.git`. Correção: aplicar `removesuffix(".git")` ao `repo` após o match (ou regex equivalente) + teste. Aproveitar para trocar `({_NAME}?)` (opcional/redundante) por `({_NAME})` em `:66-67`.
- **RV-3 [Baixo — UX/lógica, recomendado]** `src/cve_agent/setup_wizard.py:419-442`: ao re-executar o setup trocando de `api` para `cli` (ou para `claude`), chaves antigas permanecem em `ai_agent` (`api_provider`, `model`, `allow_unrestricted_cli: true`). Em particular `allow_unrestricted_cli` persiste ao voltar para `claude`, relaxando a allowlist sem que o usuário saiba. Correção: limpar/redefinir essas chaves conforme o driver escolhido (`pop` de `api_provider`/`model` no ramo cli; `allow_unrestricted_cli=False` quando `ai in ("claude","api")`).
- **RV-4 [Baixo — UX, recomendado]** `src/cve_agent/setup_wizard.py:334`: segredo já presente no ambiente/`.env` é reaproveitado silenciosamente, sem opção de trocar na re-execução (CA-8). Sugestão: perguntar "Reaproveitar? [S/n]" (no modo interativo).
- **RV-5 [Informativo]** `setup_wizard.py:543-546`: segredos são gravados antes do `config.yaml`; falha na escrita do config deixa `.env` atualizado (inofensivo, mas "sem estado pela metade" do Gate edge case 3 poderia ser estrito invertendo/agrupando). Sem ação exigida.
- **RV-6 [Informativo]** `main.py` callback `_main` carrega o `.env` inclusive em `--help`; aceitável (somente allowlist, sem override).

## Veredito
**✅ APPROVED** (Iteração 2/3)
RV-1..RV-4 resolvidos com testes; sem regressões bloqueantes no delta. (Histórico Iteração 1/3: 🔁 CHANGES REQUESTED por RV-1/RV-2.) Join permanece com o dono: exige qa-report e security-review do delta.

## Ressalvas e Aceites de Risco Ativos
- nenhum

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-REV-1]** Redação de segredos em erros é requisito recorrente e verificado só por revisão manual → **Guardrail sugerido:** teste parametrizado "no-secret-leak" que roda os comandos da CLI com segredos sentinela no ambiente e falha se o sentinela aparecer em stdout/stderr; opcionalmente regra de lint/AST proibindo `str(exc)` de `ValidationError` em mensagens ao usuário · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-REV-2]** Parsing de referências de repo sem testes de propriedade → **Guardrail sugerido:** teste com `hypothesis`/tabela de casos (`.git`, barras finais, `..`, SSH) para `parse_repo_ref` · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente

## Join da Verificação (preenchido pelo TL ao consolidar)
- `qa-report.md` presente com veredito APROVADO: (pendente — dono do join)
- Evidência de execução conferida: (pendente)
- `security-review.md`: (pendente — superfície sensível tocada)
- Este review (Iteração 2/3): ✅ APPROVED
- **Decisão:** (dono do join) — consolidar após qa-report e security-review do delta

## Anexo de decisão (task 009, 2026-12-08, sob mandato de autonomia do usuário)
- **OM-REV-1:** atendida — teste "no-secret-leak" em `tests/test_setup_e2e.py` e `sys.excepthook` com redação (`diagnostics.py`).
- **OM-REV-2:** aprovada/atendida — `tests/test_repo_ref.py` (tabela de casos de `parse_repo_ref`).
