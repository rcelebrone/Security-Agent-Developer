---
id: setup-wizard-secrets
type: guideline
domain: setup
tags: [setup, secrets, dotenv, onboarding]
summary: "Como o `cve-agent setup` guarda e carrega segredos (~/.cve-agent/.env) e as regras de leitura/escrita seguras desse arquivo"
when_to_read: "Ao mexer em setup_wizard.py, no carregamento de .env, em novas variáveis de ambiente/webhooks ou em qualquer leitura de arquivo de segredos"
connections:
  - target: home-secure-io
    relation: "detalhado por"
    reason: "E/S segura do home (fd, symlink, rollback) que implementa estas regras"
  - target: notifications-webhooks
    relation: "restringe"
    reason: "URLs de webhook são segredos: nunca em config.yaml, logs ou erros; https obrigatório"
harness:
  - "tests/test_setup_wizard.py"
  - "src/cve_agent/redact.py"
updated_at: 2026-12-04
tasks: [002, 005]
---

# Setup Wizard e Segredos

### [2026-12-04][Task 002] Segredos só em ~/.cve-agent/.env; config.yaml guarda apenas ${VAR}
- **Aprendizado / Regra:** `.env` com dir 0700 / arquivo 0600, escrita atômica (mkstemp + os.replace), valores sem `\n \r NUL '`, chaves só da allowlist (`ENV_ALLOWLIST`). Toda mensagem de erro do wizard passa por `_redact`; erros do pydantic usam `include_input=False` (o config expandido contém segredos).
- **Fonte:** Decisão de QA/Review (Security 3 iterações)
- **Harness (Guardrail Determinístico):** `tests/test_setup_wizard.py` (injeção via valor, allowlist, redação com segredo sentinela) — `pytest tests/test_setup_wizard.py`
- **Origem:** `docs/done/002-setup-wizard/`

### [2026-12-04][Task 002] Antipadrão: ler arquivo de segredos sem validar dono/modo/tipo
- **Aprendizado / Regra:** `load_env_file` abre com `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, faz `fstat` no MESMO fd e exige `S_ISREG`, dono = usuário e sem bits de grupo/outros; senão ignora com aviso. Sem `O_NONBLOCK` um FIFO congela todo comando (o carregamento roda no callback global da CLI) — SEC-005. Nunca usar timeout como mitigação (`TimeoutError` é `OSError`).
- **Fonte:** Decisão de QA/Review
- **Harness (Guardrail Determinístico):** `test_load_env_file_ignores_insecure_mode_owner_and_symlink`, `test_load_env_file_special_files_do_not_hang_or_crash`, `test_load_env_file_closes_fd`
- **Origem:** `docs/done/002-setup-wizard/`

### [2026-12-04][Task 005] SEC-003 e `.env` não-UTF8 resolvidos
- Symlink/transacionalidade e aviso de `.env` inválido foram tratados pela task 005; detalhes e regras em `home-secure-io.md`.

### [2026-12-04][Task 002] Defaults do instalador
- Política `notify_only` por padrão; `auto_pr` exige confirmação explícita (interativa) ou flag; `sandbox: none` e `allow_unrestricted_cli` só com consentimento; teste de webhook vai só ao tipo recém-configurado; `--yes` nunca envia teste real por padrão.
