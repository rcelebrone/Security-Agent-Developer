# Security Review — Task 002 (cve-agent setup)

**Iteração:** 3/3
**Data:** 2026-12-04 · **Auditor:** Security Specialist
**Escopo:** src/cve_agent/setup_wizard.py, src/cve_agent/main.py (callback + comando `setup`), install.sh, tests/test_setup_wizard.py, README.md, .env.example
**Método:** leitura do diff completo + verificação dinâmica com `CVE_AGENT_HOME` temporário (scratchpad); sem alteração de código/task.md.

## Veredito (Iteração 3/3): LIBERADO (sem Critical/High). SEC-005 RESOLVIDO e SEC-001 sem regressão; nenhum Medium aberto. Restam apenas Low (SEC-003 e os Low anteriores).

> Iteração 2/3 (histórico): LIBERADO, SEC-005 Medium novo (resíduo de SEC-001). Iteração 1/3: 1 Medium + 3 Low.

| Severidade | Qtde |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 0 (SEC-001 e SEC-005 resolvidos) |
| Low | 3 (SEC-002..004) |


## Re-verificação — Iteração 2/3 (apenas delta de src/cve_agent/setup_wizard.py)
Método: execução real com `.env` temporário no scratchpad; sem alteração de código/task.md.

| ID | Status | Evidência |
|---|---|---|
| SEC-001 | RESOLVIDO (vetores originais) · resíduo em SEC-005 | `.env` 0666 → `[]` + aviso sem conteúdo; 0600 → carrega; symlink → `[]` (O_NOFOLLOW → OSError engolido); dono≠uid coberto por `st_uid`. Sem TOCTOU: modo/dono lidos por `os.fstat` no **mesmo fd** aberto (não há `stat` prévio por path); `.read()` só após a checagem. |
| SEC-002 | RESOLVIDO | `_SAFE_BRANCH` (mesma regex do worktree) + `".." in branch` antes de gravar, tanto para flag quanto prompt; `SetupError`. |
| SEC-004 | RESOLVIDO | `exc.errors(include_input=False)` com `loc`+`msg`; `from None`. Segunda camada: `run_wizard` passa todo `SetupError` por `_redact` (`Redactor` com valores da allowlist + padrões). Verificado: sentinela no ambiente e `ghp_...` → `***`. Observação Info: o `msg` do pydantic para tag de união discriminada ecoa o valor de `type` (não é segredo hoje; com `${VAR}` em `type` vazaria na string da exceção, mas a `_redact` de `run_wizard` mascara — confirmado `leak` só antes da `_redact`). |
| Redação central | OK | `_redact` cobre env da allowlist (+ variantes URL-encoded) e padrões; usada em erro do wizard e no resultado do teste de envio. |
| Prompt reaproveitar/trocar segredo | OK | Só mostra o NOME da variável; `hide_input=True` ao trocar; `--yes` reaproveita só o já exportado (senão aborta); novo valor fica em `os.environ` só nesta execução e só vai ao `.env` via `write_env_file` (validação de valor + allowlist). Sem eco do valor. |

### SEC-005 — Medium — `load_env_file` bloqueia/falha com arquivo especial como `.env` (CWE-400 / CWE-754) [NOVO, resíduo do fix SEC-001]
`os.open(path, O_RDONLY | O_NOFOLLOW)` **bloqueia indefinidamente** se `~/.cve-agent/.env` for um FIFO sem escritor (verificado: processo travado até `timeout` rc=124). `load_env_file()` roda no callback global do Typer (`main.py:44`), então **todo comando `cve-agent` congela** (e o agente sob cron/systemd nunca inicia). Se for diretório: `os.fdopen` levanta `IsADirectoryError` não tratado (traceback no startup; o fd também vaza). Pré-condição: escrita em `~/.cve-agent` (mesma de SEC-001; só disponibilidade, sem vazamento) — Medium por quebrar a camada de defesa em profundidade/ser regressão do hardening e por afetar o gate de startup.
**Correção:** `os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)`; após `fstat`, exigir `stat.S_ISREG(st.st_mode)` (senão ignorar com aviso); embrulhar `os.fdopen` para fechar o fd em qualquer exceção (`try/finally os.close`). Observação: `TimeoutError` é subclasse de `OSError` e hoje seria engolido pelo `except OSError` — não usar timeout como mitigação. Testes: FIFO (com `signal.alarm`) e diretório como `.env` → `[]` sem travar.

## Re-verificação — Iteração 3/3 (delta: `load_env_file`, correção de SEC-005)
Método: execução real em `/tmp/claude-1000/s/574994021521/scratchpad/t/` com `signal.alarm(5)` + `timeout 60`, contagem de fds via `/proc/self/fd` antes/depois.

| Caso como `.env` | Resultado | fd vazado |
|---|---|---|
| 0600 regular (chave da allowlist) | carrega `['ANTHROPIC_API_KEY']` | 0 |
| 0666 regular | `[]` + aviso sem conteúdo | 0 |
| não-UTF8 (`\xff\xfe\x80`) | `[]` (UnicodeDecodeError engolido; fd fechado pelo `with fdopen`) | 0 |
| vazio | `[]` | 0 |
| FIFO sem escritor | `[]`, sem travar (O_NONBLOCK) | 0 |
| diretório | `[]`, sem traceback (S_ISREG) | 0 |
| symlink -> /dev/zero e symlink -> arquivo 0600 | `[]` (O_NOFOLLOW) | 0 |
| socket Unix | `[]` (open falha ENXIO) | 0 |
| `/dev/zero`, `/dev/null`, `/dev/full`, `/dev/urandom` (direto) | `[]` sem ler (S_ISREG falha antes do read) | 0 |
| inexistente | `[]` | 0 |

Análise de código: `O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW` presentes; `fstat` e `fdopen/read` operam no **mesmo fd** (sem novo `stat`/`open` por path, sem TOCTOU); ordem S_ISREG -> uid/modo -> leitura preserva SEC-001 (dono/modo/symlink); `finally` fecha o fd se ainda `>=0` (cobre `fdopen` falhando e retornos antecipados), e `fd=-1` após `fdopen` evita double-close. Leitura sem limite de tamanho só ocorre em arquivo regular do próprio usuário 0600 (sem vetor prático).
**SEC-005: RESOLVIDO.** Observação Info/Low: `.env` não-UTF8 é ignorado em silêncio (sem aviso) — melhoria de UX opcional; `fdopen` usa encoding do locale (preferível `encoding="utf-8"`).

## Achados (Iteração 1, preservados)

### SEC-001 — Medium — `load_env_file` não valida dono/permissão do `.env` (CWE-732 / CWE-276)
`load_env_file()` carrega o arquivo mesmo com modo 0666 ou dono diferente (verificado: `.env` com 0666 → `['SLACK_WEBHOOK_URL']` carregado). A allowlist mitiga `PATH/LD_PRELOAD/GIT_*`, mas um `.env` adulterado ainda pode redirecionar os webhooks (exfiltra notificações/links de aprovação), trocar `GITHUB_TOKEN`/`*_API_KEY`. Exige escrita local em `~/.cve-agent` (condição improvável), mas quebra uma camada de defesa em profundidade — o `0600` só é garantido na escrita, nunca na leitura.
**Correção:** em `load_env_file`, `st = path.stat()`; se `st.st_uid != os.getuid()` ou `st.st_mode & 0o077`, ignorar o arquivo (retornar `[]`) e emitir aviso sem conteúdo (`~/.cve-agent/.env ignorado: permissão insegura; rode chmod 600`). Usar `os.open(..., O_NOFOLLOW)` + `fstat` para evitar TOCTOU/symlink. Teste: `.env` 0666 não carrega.

### SEC-002 — Low — `base_branch` e `test_command` sem validação no wizard (CWE-88)
`--base-branch`/prompt aceitam qualquer string (ex.: iniciando com `-`). Defesa em profundidade existe a jusante (`worktree._SAFE_REF` + `..` bloqueados antes do git), então sem vetor prático; mas o setup grava config que só falhará depois. `detect_default_branch` lê o nome de `origin/HEAD` de um clone não confiável.
**Correção:** validar no wizard com a mesma regex `_SAFE_REF` (reuso/exportação) e rejeitar com `SetupError`. `test_command` segue sugestão editável vinda só de strings fixas (OK; não herda conteúdo do repo).

### SEC-003 — Low — Higiene de escrita/consistência
(a) `write_env_file` faz `os.chmod(path.parent, 0o700)` seguindo symlink e em qualquer `CVE_AGENT_HOME` apontado pelo usuário (ex.: um diretório compartilhado); (b) `read_text` do `.env` existente segue symlink; (c) `.env` e `config.yaml` são gravados em sequência, não numa transação (falha entre os dois deixa segredos sem config; sem vazamento); (d) `~/.cve-agent/config.yaml` existente está 0644 (sem segredos, só `${VAR}`, mas o `_atomic_write` já passa a produzir 0600); (e) o merge preserva chaves não allowlistadas já presentes no `.env` (nunca carregadas).
**Correção:** `Path.is_symlink()` → recusar com erro claro; chmod apenas se o dir foi criado pelo wizard ou for `~/.cve-agent`; opcionalmente podar chaves fora da allowlist no merge.

### SEC-004 — Low — `_validate` propaga `str(ValidationError)` sem redação
`SetupError(f"configuração gerada é inválida: {exc}")` valida o config **já expandido** com segredos. Hoje os modelos de webhook não têm validadores que ecoem `input_value` (verificado: não há vazamento), mas qualquer validador futuro em `url`/`bot_token` imprimiria o segredo em stderr via `_fail`. A nota do Architect previa passagem por `Redactor`, que não é aplicada no wizard.
**Correção:** passar a mensagem pelo `Redactor`/`logging_setup` ou listar apenas `loc`+`msg` (`exc.errors(include_input=False)`).

## Verificado sem achado (OK)
- **Segredos:** `.env` 0600 via `mkstemp` em dir 0700 + `os.replace` atômico (sem TOCTOU entre criação e chmod); verificado `0o100600`. Valores com `\n\r\0'` rejeitados; quoting com aspas simples (`$(id)` e crase ficam literais, mesmo se alguém der `source`). Allowlist em escrita e leitura. Não sobrescreve ambiente (`not environ.get(k)`).
- **Entrada oculta/eco:** `hide_input=True`; segredos nunca impressos (só nomes das variáveis); `config.yaml` guarda só `${VAR}`; erros do teste de envio usam `NotificationError` sem URL (`HTTP <status>` / tipo da exceção), inclusive Telegram (token no path).
- **Segredos nos subprocessos do agente:** `os.environ` passa a conter chaves do `.env`, mas agentes/sandbox usam `safe_env()` (allowlist), sem regressão. `run_cmd` do `gh`/`git clone` herda o ambiente (intencional).
- **URL/owner/repo:** regex estrita; owner/repo não começam com `-` nem `.` (testado: `-oProxy/x`, `a/..`, `a/b/../c`, `o/-x` rejeitados) → sem option injection nem path traversal; destino é um único componente `repos/<owner>-<repo>`; argv sem shell. Observação: o `--` previsto na nota do Architect não foi adicionado, mas é desnecessário dado o regex (Info). Caso `o/r\n` é normalizado por `strip()` antes — sem impacto.
- **https no teste de webhook:** `validate_webhook_url` antes do envio e antes de gravar (http só loopback, comportamento herdado).
- **Sandbox fail-closed:** sem `bwrap` → `sandbox: none` só com confirmação explícita (default False); em `--yes` sem bwrap o setup aborta (não há opt-out silencioso). `allow_unrestricted_cli` (gemini/aider) idem: default False e erro em `--yes`. `auto_pr` exige flag explícita em `--yes`; interativo exige confirmação. Nenhuma alteração em `sandbox.py`/`permissions.py`.
- **install.sh:** `set -euo pipefail`, sem `curl|sh`, sem sudo, variáveis aspadas, `"$@"` repassado só ao `cve-agent setup`; `pip install -e .` local. Info: sem pinagem por hash (dependência de supply chain herdada do projeto).
- **README/.env.example:** apenas variáveis vazias; sem segredos.

## Aceites de Risco
- nenhum (sem Critical/High).

## Oportunidades de Melhoria (Insumo Compound)
1. **Guardrail determinístico (se aprovado):** (Iter. 2: incluir casos FIFO e diretório como `.env`, com `signal.alarm`, no mesmo teste — cobre SEC-005.) teste de regressão/`hooks` que falhe se `load_env_file` aceitar `.env` com `mode & 0o077` ou dono diferente (cobre SEC-001), e um teste que afirme que nenhuma exceção do módulo `setup_wizard` contém o valor de um segredo (fuzz com valor-sentinela em `os.environ`, cobre SEC-004).
2. Extrair a validação de ref/branch (`_SAFE_REF`) para módulo comum reutilizado por wizard, `add-repo` e config (single source of truth).
3. Adicionar `# pip-audit`/`dependency-lock` ao `install.sh --check` para avisar sobre CVEs nas dependências do próprio agente.

## Memória (sugestões ao compound)
- `memories/guidelines.md`: antipadrão — "carregar segredo de arquivo sem checar dono/modo" (2026-12-04).
- `memories/architecture.md § Modelo de Ameaças`: `~/.cve-agent/.env` (0600, allowlist, sem override) com ressalva SEC-001.
