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
  - "scripts/check.sh"
  - "scripts/mutation-securefs.py"
  - "tests/test_securefs_key.py"
  - "tests/test_commit_pair_invariants.py"
  - "tests/test_env_roundtrip.py"
updated_at: 2026-12-08
tasks: [005, 008, 009]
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

### [2026-12-07][Task 008] `approval.key`, `Database`, `config`, `init` e sandbox também passam por `securefs`; `KNOWN_DEBT = ()`
- **Regra:** `approval.key` só via `load_or_create_key(_in_home)` (`KeyFileError` de mensagem fixa; criação `O_EXCL` + `link`; `fix_mode` só no home exato, nunca no caminho de requisição — SEC-040). `Database(path, harden_parent=True)` só em main/runtime/setup, nunca server/service; sqlite abre por caminho, então: validar por fd, pré-criar ("criado por mim"), recheck dev/ino antes de `_migrate`. `.env` recusa separadores Unicode/C0/C1/`\t`/`'`. Backup `.cve-agent-rollback-*` nunca é apagado. Sandbox copia credenciais só se regulares (1 MiB/16 MiB).
- **Fonte:** Security SEC-018..043, QA, Review da task 008 · ADR 001 rev. 3 emendada (D14–D20)
- **Harness:** `scripts/check.sh` (gate único), `scripts/mutation-securefs.py` (rodar com `.venv/bin/python`; 187 mutantes, 0 injustificados), `tests/test_securefs_guardrail.py` (allowlist teto 6)

### [2026-12-08][Task 009] `commit_pair` sob `flock`, erros tipados e `.gitignore` do que o securefs cria
- **Regra:** `commit_pair` toma `flock(LOCK_EX|LOCK_NB)` no fd do home (segundo setup falha com mensagem fixa; sem suporte de FS → aviso e segue). Decisão de código por **tipo** (`SymlinkRefusedError`/`NotRegularError`), nunca por `in str(exc)` (guardrail AST). `_copy_backup` limitado a 64 KiB; backup só é citado se ainda existe. Todo prefixo de arquivo que o securefs cria (`TMP_PREFIX`, `BAK_PREFIX`) deve estar no `.gitignore` (teste de contrato) — backups guardam o `.env` anterior.
- **Fonte:** Security 009 + re-verificação 004 (SEC-004-R1 High) · ADR 001 E10
- **Harness:** `tests/test_commit_pair_invariants.py`, `tests/test_gitignore.py`, `tests/test_securefs_guardrail.py`, `scripts/.securefs.sha256` (aviso de reexecutar `.venv/bin/python scripts/mutation-securefs.py` quando `securefs.py` muda), `scripts/smoke-install.sh`

