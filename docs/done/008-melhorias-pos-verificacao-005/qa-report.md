# QA Report — Task 008

**Executor:** 🧪 QA Specialist · **Data:** 2026-12-07 · **Iteração:** 1/3

## Escopo e Ambiente
- Branch `fix/008-melhorias-pos-verificacao-005`, working tree **não commitado** (diff contra `main`: 29 arquivos modificados, +3476/-313, mais os não rastreados abaixo). Linux (WSL2), Python 3.12.16, `.venv/bin/python`. Nenhum arquivo do repo foi alterado por este gate.
- Arquivos novos (não rastreados): `scripts/audit_report.py`, `scripts/check.sh`, `scripts/mutation-securefs.py`, `src/cve_agent/diagnostics.py`, `tests/test_approval_key.py`, `tests/test_commit_pair_invariants.py`, `tests/test_diagnostics.py`, `tests/test_env_roundtrip.py`, `tests/test_sandbox_credentials.py`, `tests/test_securefs_key.py`, `tests/test_securefs_mutation_kills.py`, `tests/test_setup_e2e.py`; mais `security-review.md` (e `review.md`, produzido em paralelo) na pasta da task.
- `sha256 src/cve_agent/securefs.py = ee9f2394d5df083d…`, idêntico ao registrado nas Evidências (o relatório de mutação colado vale para este código).
- Sondagens comportamentais com `CVE_AGENT_HOME` temporário e `HOME` falso, em `/tmp/claude-1000/s/600004058459/scratchpad/p/`. Mutação sanity em CÓPIA, em `/tmp/claude-1000/s/600004058459/scratchpad/base`.

## Execução
Saída real, re-executada por mim (não copiada das Evidências do task.md):

```
$ scripts/check.sh          -> rc=0
All checks passed!                                  (ruff check .)
156 files already formatted                         (ruff format --check .)
Success: no issues found in 50 source files         (mypy src)
============================= 841 passed in 28.63s ==============================

$ .venv/bin/python -m pytest -q --cov=cve_agent      (execução separada)
841 passed in 35.60s
approvals/tokens.py 100% · config.py 97% · database.py 92% · diagnostics.py 100% · main.py 90%
runtime.py 95% · sandbox.py 89% · securefs.py 98% · setup_wizard.py 94% · TOTAL 3842 stmts 230 miss 94%

$ scripts/mutation-securefs.py --self-check
self-check: mutante trivial morto; baseline verde   (rc=0)
```
`git diff --stat main -- pyproject.toml` vazio (sem alteração de manifesto). A mutação completa (187 mutantes, ~4 min) NÃO foi re-executada, por instrução do caller. Conferi o relatório das Evidências (178 mortos, 3 timeouts, 6 sobreviventes justificados, 0 injustificados) e o hash do `securefs.py`.

| Verificação | Comando / Método | Resultado |
|---|---|---|
| Suíte de testes | `scripts/check.sh` + `pytest --cov=cve_agent` | ✅ 841/841 (2 execuções); cobertura 94% (≥93%); securefs 98% (≥90%) |
| Lint / Format / Tipos | ruff check, ruff format --check, mypy src | ✅ ✅ ✅ |
| **CA-1** (`approval.key`) | sonda `key_probe.py` com `CVE_AGENT_HOME` temporário | ✅ symlink, dangling, FIFO (0,00 s, sem travar), diretório, bits 0644/0640, vazia, curta, não-hex, não-UTF-8, >4 KiB e 65 hex ímpares → `KeyFileError` com mensagem fixa idêntica; sentinela ausente de `str/repr/args`; `__context__`/`__cause__` = None; dangling NÃO cria o alvo. Chave válida de 64 hex (com e sem `\n`) aceita (A4). Home 0755 → 0700 com aviso, chave 0600. Dono alheio (`os.getuid` simulado) → fatal "não é um diretório seu" (A12). Concorrência: 24 processos → 1 chave única, 1 arquivo 0600, sem `.cve-agent-tmp-*`. `CVE_AGENT_HOME` symlink → recusado. CLI real: `scan-now` com chave inválida → exit 1, mensagem fixa, sem traceback |
| **CA-2** (guardrail) | leitura de `tests/test_securefs_guardrail.py` + grep em `src` | ✅ `KNOWN_DEBT = ()`; `HOME_MODULES` com os 7 módulos (setup_wizard, config, main, runtime, database, tokens, sandbox); allowlist 6/6 com motivo. `grep` por `os.open/replace/...`/`shutil` fora de `securefs.py`: só `database._harden_satellites` (`dir_fd` + `O_NOFOLLOW`, aceito pelo join), `sandbox` (tempdir descartável) e usos fora do home (`shutil.which`, `rmtree` de worktree) |
| **CA-3** (`.env` Unicode) | wizard real via subprocess com webhook contendo `\x0b \x85     \x0c \x1c \x00 ' \t` | ✅ 9/9 recusados com mensagem fixa, home vazio, sem eco do valor. Ida e volta com valor exótico (`espaço # $ \ " é 😀`) → `.env` e `load_env_file` devolvem o valor idêntico. `.env` legado com `\x0b` → erro cita só a chave (`NVD_API_KEY`), arquivo intacto, sem vazar |
| **CA-4** (`CVE_AGENT_HOME`) | wizard real com `""` e `"   "`, cwd separado | ✅ vazio e espaços → `~/.cve-agent` sob `HOME`; cwd permanece vazio |
| **CA-5** (backup) | injeção `os.replace` falhando no 2º e no 3º (rollback) | ✅ mensagem "estado possivelmente divergente … preservado como `.cve-agent-rollback-<16 hex>`", backup 0600 com o conteúdo antigo. Nova execução: aviso do backup anterior no início, o backup sobrevive. Nome hostil plantado (`[bold]x` + ESC) não aparece na saída (sem 0x1b) e não é removido |
| **CA-6** (`audit-deps`) | `PYTHON=shim` (emula `-I -m pip_audit`) cobrindo 13 cenários | ✅ limpo → 0; vuln → 1; vuln com rc 0 → 1; ignore inválido → 2; `PYTHON` inexistente e venv sem `pip_audit` → 3; JSON vazio, `dependencies: []`, `[]`, `NaN`, `vulns: null`, `vulns: "boom"`, `skip_reason`, pin ausente, JSON limpo com rc 1, falha de rede → 4. Teto de 180 d (180 ok, 181 → 2), expirada → 2, dígitos Unicode → 2. `pip_audit.py` plantado no cwd não executa (exit 3, sem arquivo criado). ⚠️ README descreve o comportamento de forma imprecisa (ver **D1**) |
| **CA-7** (sandbox) | `Sandbox.cli_profile` com `HOME` falso | ✅ regular → cópia 0600 (umask 0), dir do perfil 0700; symlink final, dangling, FIFO (0,00 s), diretório, >1 MiB, `.claude.json` >16 MiB e symlink → pulados com aviso que nomeia o arquivo; exatamente 1 MiB e 16 MiB copiam; pai `~/.claude` symlink copia |
| **CA-8** (I7) | e2e + sondas: 2ª gravação falha sem `.env`, sem `state.db`, e com `state.db` preexistente | ✅ `listdir(home)` volta ao estado anterior em todos; `state.db` preexistente não é removido |
| **CA-9** (I8) | `sitecustomize` que executa o 1º `replace` e levanta `KeyboardInterrupt` | ✅ rc 130, `.env` antigo intacto e `config.yaml` ausente |
| **CA-10** | `git diff main -- README.md` + ADR 001 | ⚠️ README atualizado, ADR com nota D13 e D14–D20. Imprecisão no README (**D1**) |
| **CA-11** | grep | ✅ sem `assert` em `setup_wizard.py`; teste usa `traceback.format_exception` real |
| **CA-12** | execução de `test_securefs_guardrail.py` (92 testes) + mutantes | ✅ detector coberto por casos sintéticos, 6/6 |
| **CA-13** (debug) | wizard real com falha injetada (`OSError` com sentinela na mensagem/path) | ✅ `CVE_AGENT_DEBUG=1` → só `SecureFsError` + `arquivo:linha em função`; sem mensagem, sem sentinela do OSError, sem segredo. `true`/ausente → mensagem fixa |
| **CA-14** | `write_env_file` (docstring "API pública estável") + `ruff format --check .` + `scripts/check.sh` | ✅ `check.sh` roda os 4 gates, no README |
| **CA-15** | `tests/test_setup_e2e.py` (2 testes, subprocess real) + minhas sondas independentes | ✅ stdout/stderr sem segredo; `.env`/`listdir(home)` restaurados |
| **CA-16** | `--self-check` re-executado; relatório e hash conferidos | ✅ (sem re-execução completa, por instrução) |
| **CA-17** | gates acima | ✅ suíte/ruff/format/mypy verdes, cobertura 94%. "Security LIBERADO" é do join (security-review.md) |
| `Database` (E2) | sonda `db.py` | ✅ `state.db` symlink/dangling/FIFO/diretório, `-wal` symlink, `-shm` dangling e `-journal` FIFO → `SecureFsError` fixo, alvo do symlink intacto; 300 falhas → delta de fds 0; relativo não altera o cwd; troca de inode entre connect e uso → detectada, impostor com 0 bytes escritos; preexistente 0644 → 0600; `harden_parent` só age no home exato |
| `harden_parent` | `grep` em `src` + mutação | ✅ `True` só em `main.py` (4×), `runtime.py` e `setup_wizard.py`; nunca em `approvals/server.py`/`service.py`. Mutação "hardening sempre ativo" é morta pelo teste. Falha no handler HTTP → 500 genérico (mutante morto) |
| FIFO em `.env`, `state.db` e `config.yaml` no wizard | subprocess com timeout | ✅ recusados sem travar, sem traceback |
| CLI `init`/`add-repo` | subprocess | ✅ `config.yaml` 0600; symlink recusado com "use o caminho real", alvo intacto; `CVE_AGENT_HOME` com marcação Rich → erro limpo sem traceback; YAML inválido → só linha/coluna, sem trecho |

### Mutação sanity própria (cópia em `scratchpad/base`, suíte completa, repo intocado)
| # | Mutante | Resultado |
|---|---|---|
| M1 | `tokens.verify_token`: remover `action not in ACTIONS` | ⚠️ SOBREVIVEU (defesa em profundidade; o MAC cobre a ação, não forjável sem a chave) |
| M2 | `tokens`: expiração `>=` → `>` | ⚠️ SOBREVIVEU (falta teste de fronteira exata) |
| M3 | `database`: recheck de inode invertido | ✅ morto (76 falhas) |
| M4 | wizard: remover `len(splitlines)==1` de `_value_ok` | ⚠️ SOBREVIVEU, **equivalente hoje** (a regex `_BAD_VALUE` já cobre todos os separadores do Python 3.12; a guarda só vale para versões futuras) |
| M5 | sandbox: limite de credencial 1 GiB | ✅ morto |
| M6 | main: `_fail` sem `escape` | ✅ morto (3 testes) |
| M7 | server: remover captura de `SecureFsError`/`sqlite3.Error` | ✅ morto (3 testes) |
| M8 | database: `harden_parent` sempre ativo | ✅ morto |
| M9 | runtime: `harden_parent=True` → `False` | ⚠️ SOBREVIVEU (quase equivalente: `load_or_create_key` já aplica `fix_mode` no home) |
| M10 | wizard: retirar substitutos isolados da regex | ✅ morto |
| M12 | database `_harden_satellites`: `fchmod 0o600` → `0o644` | ⚠️ SOBREVIVEU. Verifiquei na sonda que satélites preexistentes 0644 viram 0600 no código real. O journal padrão não é WAL, então o impacto é baixo, mas nenhum teste trava o `0o600` do satélite |

## Defeitos Encontrados
- **[D1][Sev3]** README imprecisa sobre o que o `audit-deps.sh` audita — `README.md:143-144` ("sobre os pins do ambiente (as versões fixadas pelo projeto, não o que estiver instalado por acaso)"). O código faz o oposto do parêntese: `scripts/audit_report.py::environment_pins` (linhas 117-127) congela as versões **instaladas** no ambiente (`importlib.metadata.distributions()`, exceto o próprio projeto), não os pins de `pyproject.toml`/lockfile. O ADR (D13 nota) descreve corretamente ("pins do ambiente, via `importlib.metadata`"). O teste `test_audit_uses_environment_pins` só checa a presença de "pins do ambiente" e a ausência de "ambiente instalado", então não pega a contradição. Impacto: o leitor acredita que a auditoria cobre as versões declaradas, quando cobre o venv de quem rodar. Reprodução: `grep -n "environment_pins" -A10 scripts/audit_report.py` e comparar com o README. Contrariar o CA-6 ("README descreve o comportamento real") é **parcial**. Correção sugerida: trocar o parêntese por "as versões instaladas no venv ativo (use um venv limpo com `pip install -e '.[dev]'` para refletir o projeto)". Não bloqueia por si só; o TL decide.
- **[D2][Sev4]** `approval.key` editada com fim de linha CRLF ou espaço final é recusada como inválida (regex `\n?` apenas). É fail-closed e coerente com A1, e a mensagem manda remover o arquivo, mas não diz que o motivo foi o formato. Cosmético.
- **[D3][Sev4]** Lacunas de teste reveladas pela mutação própria (M2 fronteira de expiração de token, M12 `fchmod 0600` de satélite, M1/M9 defesas redundantes). Nenhum comportamento incorreto foi observado.
- Observação (não é defeito): `.claude.json` ou `.credentials.json` symlinkado no final do caminho (dotfiles) é pulado com aviso, e o agente `claude` roda sem credenciais copiadas. É a decisão [A5], já sinalizada ao usuário. Vale destacar no resumo de entrega, porque quem versiona `~/.claude.json` por symlink perde a cópia silenciosamente (só `log.warning`).
- Observação: o código compara dono com `os.getuid()` (não `geteuid`). Em processo setuid/`sudo -E` a decisão usa o uid real. Sem impacto no uso previsto.

Nenhum defeito Sev1 ou Sev2.

## Superfícies Sensíveis (manager § 🚧)
Segredos/chaves/tokens (`approval.key`, HMAC), persistência (SQLite/`state.db`, escrita transacional do `.env`/`config.yaml`), entrada→saída (`.env`, Rich markup nas mensagens), integração de credenciais (sandbox) e supply chain (audit-deps) foram todas **previstas** e cobertas pelo gate Security (`security-review.md`, SEC-018..039). Não encontrei superfície não prevista. Outros itens da checklist não foram tocados: upload/download, CORS/CSP, (de)serialização não confiável, dinheiro, PII.

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-QA-1]** O teste de README só verifica fragmentos de texto, então não pega afirmações contraditórias ao código (D1) → **Guardrail sugerido:** teste que extrai do README as afirmações de comportamento verificáveis (ex.: "pins do ambiente") e as confronta com um fato executável (ex.: `audit_report.py pins` retorna as versões de `importlib.metadata` do venv); ou ao menos checklist de doc em `memories/guidelines.md` ("README afirma comportamento ⇒ teste de caracterização") · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-2]** Mutação estendida além do `securefs.py`: a amostra manual achou 4 sobreviventes em `tokens.py`/`database.py`/`runtime.py` → **Guardrail sugerido:** generalizar `scripts/mutation-securefs.py` para um `scripts/mutation-core.py` com lista declarativa de módulos (`tokens.py`, `database.py`, `sandbox.py`, `setup_wizard._value_ok`) e tabela `EQUIVALENT`, executado manualmente por ciclo e antes do release (fora do pytest) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-3]** O `scripts/check.sh` não roda a cobertura nem o limiar (`--cov-fail-under=93`) → **Guardrail sugerido:** `check.sh` com `pytest --cov=cve_agent --cov-fail-under=93` (skill `coverage-gate`), para a regressão de cobertura virar falha de CLI · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-4]** Teste de fronteira `now == exp` em `verify_token` e `fchmod 0600` de satélite pré-existente (M2, M12) → **Guardrail sugerido:** 2 testes pequenos em `tests/test_approvals.py` e `tests/test_database.py` · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente

## Critérios de Saída
- [x] Todos os CAs do DoD verificados individualmente (CA-6/CA-10 com ressalva D1)
- [x] Suíte completa executada e verde (841/841, cobertura 94%, `check.sh` rc=0)
- [x] Zero defeitos Sev1/Sev2 abertos
- [x] Superfícies Sensíveis avaliadas: 🔒 Security já no fan-out; nenhuma superfície não prevista

**Veredito:** ✅ APROVADO (com 1 defeito Sev3 e 2 Sev4 no relatório, para o TL decidir se D1 bloqueia). Iteração 1/3.
<!-- Gate paralelo (manager § 🔀): o QA NÃO altera o task.md — o join do TL consolida Status e Log. -->
