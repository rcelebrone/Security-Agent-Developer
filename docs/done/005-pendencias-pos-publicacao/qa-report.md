# QA Report — Task 005

**Executor:** 🧪 QA Specialist · **Data:** 2026-12-04 · **Iteração:** 1/3

## Escopo e Ambiente
Branch `fix/005-hardening-setup-readme` (base `3cde8f4`), working tree NÃO commitado: 6 arquivos modificados
(README.md, memories/architecture.md, pyproject.toml, main.py, setup_wizard.py, tests/test_setup_wizard.py) e novos
(`src/cve_agent/securefs.py`, `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, `.pip-audit-ignore`, `docs/adr/`,
7+ arquivos `tests/test_*.py`). Linux/WSL2, `.venv/bin/python`. Scripts de comportamento real em
`/tmp/claude-1000/s/600004058459/scratchpad/beh*.py` (subprocess/CliRunner com `CVE_AGENT_HOME` temporário).
`git tag`: apenas `checkpoint/005-pre-w1..w3`; branches intactas; `git status` idêntico antes/depois (nenhum arquivo do repo alterado por mim).

## Execução (saída real, re-executada por mim)
| Verificação | Comando / Método | Resultado |
|---|---|---|
| Suíte + cobertura | `.venv/bin/python -m pytest --cov=cve_agent -q` | ✅ `410 passed in 19.01s`; TOTAL 93%; `securefs.py` 91%; `setup_wizard.py` 94% (era 88%); `main.py` 88% |
| Lint | `.venv/bin/ruff check .` | ✅ `All checks passed!` |
| Format | `.venv/bin/ruff format --check .` | ⚠️ `1 file would be reformatted` = `tests/test_gitignore.py` (pré-existente na main, task 004; não conta). `140 already formatted` |
| Tipos | `.venv/bin/mypy src` | ✅ `Success: no issues found in 49 source files` |
| CA-1 | `sed` README + `pytest tests/test_readme.py` | ✅ linha 13: `git clone https://github.com/rcelebrone/Security-Agent-Developer.git && cd Security-Agent-Developer`; sem `<url-do-repositorio>`; 3 passed |
| CA-2 | beh.py: home = symlink dangling; home = symlink -> dir com `.env` sentinela | ✅ rc=1, mensagem "link simbólico…", alvo dangling NÃO criado, dir real continua só com `.env`, sentinela ausente de stdout/stderr |
| CA-3 | beh2.py: `os.replace` forçado a falhar só para `config.yaml` (OSError com sentinela na msg) | ✅ rc=1 `falha ao gravar o config.yaml; .env restaurado`; `.env`=`GITHUB_TOKEN='old'`, `config.yaml`=`old: 1`, sem temporários/bak remanescentes; sentinela não vazou. Variante config.yaml-diretório: recusa em prepare, `.env` intacto |
| CA-4 | beh.py: `.env` com `\xff`+sentinela, `cve-agent status` | ✅ stderr: `aviso: …/.env ignorado (não é UTF-8 válido); recrie com cve-agent setup`, sem conteúdo; prossegue (erro seguinte é só "config não encontrado") |
| CA-5 | `parse_repo_ref` direto | ✅ ERR: `org/repo.git.git`, URL e SSH `.git.git`, `repo.GIT.git`, `org/.git`, `org/..git`; OK: `repo.git`→`repo`, `repo.git/`, `repo.gitx`, URL c/ barra final |
| CA-6 | itens acima + Security no fan-out | ✅ do lado QA (Security: join) |
| CA-7 | testes SEC-001..012 (suíte) + mutação sanity (abaixo) + comportamento real | ✅ do lado QA; verificação de mitigação é do `security-review.md` |
| CA-8 | beh3: `Database` levanta `RuntimeError("boom <sentinela>")` no setup | ✅ rc=1, msg fixa `(RuntimeError); nada sensível foi exibido`, sem traceback/locals/sentinela; `pretty_exceptions_enable/show_locals=False` em `main.py` |
| CA-9 | beh2/beh3: setup digitado + `_proc_env()` | ✅ sentinela em nenhum `os.environ` antes/depois (falha e sucesso); `_proc_env` só mantém `GITHUB_TOKEN`; sucesso: `.env` tem o segredo (0600), `config.yaml` só `${CUSTOM_WEBHOOK_URL}` |
| CA-10 | `docs/adr/001-*.md` (rev. 2 Aceito, referenciado pelo Architect) | ✅ presente |
| CA-11 | `pytest tests/test_typer_ast.py` (+ mutação `show_locals=True` mata o teste) | ✅ |
| CA-12 | `tests/test_securefs_guardrail.py` + mutações em `securefs` | ✅ |
| CA-13 | (a) `audit-deps.sh` sem `pip-audit` no PATH; (b) com `pip-audit` falso e exceções; (c) execução real em venv isolado (`uv venv` + `pip-audit` + projeto) | ✅ (a) exit **3**; exceção expirada (`CVE-2020-0001 expira 2020-01-01 …`) → exit **2**; sem motivo → exit **2**; exceção válida → 0 e `.pip-audit-ignore` restaurado; fake "Found 1 known vulnerability" → exit **1**; fake erro de rede → exit **4**; real: `No known vulnerabilities found` / `audit-deps: OK` / exit 0. README (linhas 134-140) bate com o script (comando, `--strict`, rede, fora do pytest, formato `ID  expira AAAA-MM-DD  motivo`) |

### Edge cases extras (beh3.py, todos ✅)
- `.env` hardlinkado a outro arquivo: setup substitui sem alterar o alvo do hardlink; temporário órfão `.cve-agent-tmp-*` que é symlink não é seguido.
- `.env` 0644 no loader → ignorado com aviso `chmod 600 …`, sem conteúdo.
- `CVE_AGENT_HOME` com ESC (`\x1b[31m`) → caminho sanitizado (`\x1b`) em aviso e erro.
- `repos/` como symlink → recusa, nada criado no alvo.
- Valor com quebra de linha / aspas → rejeitado com mensagem fixa (webhook com `'"$` → rc=1 limpo).

### Mutação sanity (cópia em scratchpad; base 149 passed nos 4 arquivos-alvo)
Todos os mutantes foram mortos por testes existentes: remover checagem `.git.git`; remover `O_NOFOLLOW` do open do diretório; anular rollback do `.env`; desligar `forbid_mode_bits`; trocar `except UnicodeDecodeError`; `ORPHAN_MAX_AGE_S` negativo; `show_locals=True`; remover checagem de dono em `open_child_dir`. G2/G5 (red não comprovado pelo Developer) estão cobertos na prática por esses mutantes.

## Defeitos Encontrados
- **[D1][Sev4]** Após falha no commit (ex.: 2ª gravação), `state.db` criado por `before_commit` (SEC-011/D6) permanece em `~/.cve-agent` embora `.env`/`config.yaml` voltem ao estado anterior. Inofensivo (banco vazio, `_check_state_files` o aceita num re-setup), apenas ressalva cosmética ao "estado consistente". Reproduzir: beh2.py (home fresco, `os.replace`→config.yaml falhando). Não bloqueia.
- **[D2][Info]** `tests/test_gitignore.py` fora do `ruff format` (pré-existente, task 004) — fora do escopo.

Nenhum Sev1/Sev2/Sev3.

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-QA-1]** Gate de formato quebrado na main (`tests/test_gitignore.py`) → **Guardrail sugerido:** rodar `ruff format --check .` como passo obrigatório do `linter-enforcer`/hook pré-commit, corrigindo o arquivo numa task trivial · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-2]** Teste de integração com subprocess real (CLI sem CliRunner) para a falha da 2ª gravação e para "nenhum segredo em stdout/stderr/environ", hoje só em CliRunner → **Guardrail sugerido:** `tests/test_setup_e2e_subprocess.py` com `CVE_AGENT_HOME` temporário e sentinela · **Decisão:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-3]** Limpar `state.db` vazio criado pelo `before_commit` quando o commit falha e o banco não existia antes (D1) → **Guardrail sugerido:** teste "após falha de commit, listdir(home) == snapshot anterior" · **Decisão:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-4]** Mutation testing leve (ex.: script com os mutantes acima ou `mutmut` restrito a `securefs.py`) para comprovar o red do TDD de forma determinística · **Decisão:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente

## Critérios de Saída
- [x] Todos os CAs do DoD verificados individualmente (CA-7 quanto à parte de testes/comportamento; mérito de segurança é do Security)
- [x] Suíte completa executada e verde (410 passed, cobertura 93%; lint e mypy verdes; único format-fail é pré-existente)
- [x] Zero defeitos Sev1/Sev2 abertos
- [x] Superfícies Sensíveis avaliadas: 🔒 Security já no fan-out (segredos, persistência/FS). Nenhuma superfície não prevista encontrada.

**Veredito:** ✅ APROVADO (Iteração 1/3) — ressalva Sev4 D1 para decisão do TL.
