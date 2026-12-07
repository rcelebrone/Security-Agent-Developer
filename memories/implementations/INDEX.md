# 🧠 Mapa Sináptico de Memórias — `memories/implementations/INDEX.md`

> **Protocolo de Economia de Tokens (Leitura Seletiva para IAs):**
> 1. **NUNCA** leia todos os arquivos de `memories/implementations/` de uma vez.
> 2. Consulte a tabela abaixo pelo **Domínio / Assunto** ou **Summary** da sua task.
> 3. Ao identificar um nó candidato, leia primeiro o **Header Semântico YAML (linhas 1–20)** do arquivo (`when_to_read` e `connections`).
> 4. Leia o corpo completo **apenas** dos nós relevantes para o escopo atual e siga as **Sinapses (`connections`)** apontadas no header caso sua alteração impacte os assuntos conectados.

## Grafo de Nós Atômicos e Conexões Sinápticas

| Nó (Arquivo) | Tipo | Domínio | Summary (O que governa) | Sinapses (`connections` ↔) | Harness Vinculado | Atualizado |
|---|---|---|---|---|---|---|
| `setup-wizard-secrets.md` | `guideline` | `setup` | Segredos do `cve-agent setup`: `.env` 0600, allowlist, leitura segura, redação de erros | `↔ notifications-webhooks.md` (restringe) | `tests/test_setup_wizard.py` | 2026-12-04 |
| `home-secure-io.md` | `guideline` | `setup` | E/S segura do home (~/.cve-agent): fd, `O_NOFOLLOW`, rollback, erros sem segredo, `pip-audit`, approval.key, state.db, mutação | `↔ setup-wizard-secrets.md` (detalha) | `tests/test_securefs_guardrail.py`, `tests/test_typer_ast.py`, `scripts/audit-deps.sh` | 2026-12-04 |

<!-- Exemplo de linha preenchida pela skill compound:
| `payment-button.md` | `guideline` | `checkout` | Regras de estado de loading, idempotência e feedback do botão de pagamento | `↔ stripe-webhook.md` (aciona), `↔ currency-format.md` (usa) | `.eslintrc.json` | 2026-11-02 |
-->
