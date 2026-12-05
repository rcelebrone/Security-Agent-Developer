---
id: home-secure-io
type: guideline
domain: setup
tags: [securefs, symlink, toctou, fd, rollback, secrets, home]
summary: "E/S segura do home do cve-agent (~/.cve-agent): por fd, sem seguir symlink, dono/permissão, gravação em duas fases com rollback, erros sem segredo"
when_to_read: "Ao ler/gravar qualquer arquivo em ~/.cve-agent (home_dir()), mexer em securefs.py/setup_wizard.py, no loader do .env, em approval.key, state.db ou em mensagens de erro/traceback que possam tocar segredos"
connections:
  - target: setup-wizard-secrets
    relation: "detalha"
    reason: "implementa as regras de leitura/escrita segura do .env citadas lá"
harness:
  - "tests/test_securefs.py"
  - "tests/test_securefs_guardrail.py"
  - "tests/test_typer_ast.py"
  - "tests/test_setup_commit.py"
  - "tests/test_setup_errors.py"
  - "scripts/audit-deps.sh"
updated_at: 2026-12-04
tasks: [005]
---

# E/S segura do home (securefs)

### [2026-12-04][Task 005] Todo acesso ao home passa por `securefs` (fd + `O_NOFOLLOW` + `dir_fd`)
- **Regra:** nunca `read_text`/`write_text`/`chmod`/`os.replace`/`mkstemp`/`open()` por caminho em módulos que tocam o home. Usar `open_home`, `secure_read` (limite 64 KiB, `fstat` no mesmo fd, `S_ISREG`, dono), `create_tmp` (0600, `O_EXCL`) e `commit_pair` (prepare/commit com rollback). Symlink (inclusive dangling) ou dono alheio em home/`repos/`/`state.db*`/`config.yaml` → recusar com mensagem fixa. Home do usuário com bits frouxos → `fchmod 0700` com aviso. Pais symlinkados são aceitos (só o componente final é validado).
- **Fonte:** decisão do usuário (recusar symlink) + Security (SEC-001..012) · ADR 001 rev. 2
- **Harness:** `tests/test_securefs_guardrail.py` (AST sobre `HOME_MODULES`; `KNOWN_DEBT` explícita; falha se módulo novo tocar o home sem classificação) — `pytest tests/test_securefs_guardrail.py`

### [2026-12-04][Task 005] Erros e tracebacks nunca carregam segredos
- **Regra:** `typer.Typer(..., pretty_exceptions_enable=False, pretty_exceptions_show_locals=False)`; exceções inesperadas do setup viram `SetupError` de mensagem fixa (classe + errno), levantado fora do `except` (sem `__context__`); nunca `str(exc)`/`repr` de erro que possa ter bytes/valores. Segredos digitados ficam em overlay local, nunca em `os.environ`; subprocessos do setup com `env` explícito (só `GITHUB_TOKEN`).
- **Harness:** `tests/test_typer_ast.py` (falha se `Typer(` sem `show_locals=False`), `tests/test_setup_errors.py` (sentinela em str/repr/traceback/stdout/stderr)

### [2026-12-04][Task 005] Dependências: `pip-audit` por script que falha fechado
- **Regra:** `scripts/audit-deps.sh` audita os pins do ambiente (sem o projeto editável, pois `--strict` falha com `distribution marked as editable`); exceções só em `.pip-audit-ignore` com ID + expiração + motivo; sem `pip-audit` → exit 3; não conseguir auditar → exit 4. Exige rede, fica fora do pytest.
- **Harness:** `tests/test_audit_deps.py`, `scripts/audit-deps.sh`

### [2026-12-04][Task 005] Dívida conhecida (task 008/009)
- `approvals/tokens.py` (`approval.key`, SEC-013 Medium), `config.load_raw`, `Database`/`state.db`, `init` ainda por caminho; estão em `KNOWN_DEBT` do guardrail. Achados Low: SEC-014 (`.env` e quebras de linha Unicode), SEC-015 (`CVE_AGENT_HOME=""`), SEC-016, SEC-017.
