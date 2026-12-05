# Security Review — Task 005 (modo: threat modeling pré-implementação)

**Auditor:** security-specialist · **Data:** 2026-12-04 · **Iteração:** 1/3
**Escopo:** ADR 001 (Proposta), `src/cve_agent/setup_wizard.py`, `src/cve_agent/config.py`, `src/cve_agent/main.py` (callback/`setup`), `src/cve_agent/proc.py` (herança de ambiente). Nada de código de produção foi alterado.
**Superfícies:** segredos/chaves/tokens · persistência (arquivos locais, SQLite) · (de)serialização de `.env`/YAML.

## Modelo de ameaça
- **Ativos:** `~/.cve-agent/.env` (API keys, webhooks, tokens), integridade de `config.yaml`, diretório de clones `repos/` (o agente roda git/IA dentro deles), `state.db`.
- **Atacantes considerados:** (A) outro usuário local, quando o home pré-existe com bits frouxos ou em diretório compartilhado; (B) ferramenta de dotfiles/sync/backup que cria symlinks ou arquivos inesperados no home; (C) falha acidental (disco cheio, EACCES, Ctrl-C, kill) que expõe segredo em terminal/CI ou deixa estado divergente.
- **Fora de escopo (aceito):** processo malicioso do **mesmo uid** com escrita em `~`. Ele já lê o `.env` 0600; nenhuma mitigação de caminho de arquivo o detém. Esse é o motivo pelo qual TOCTOU/pais-symlink são Medium/Low, não High.
- Tipos de risco (STRIDE): T (symlink/troca), I (traceback, env herdado, mensagens), D (FIFO, arquivo gigante, estado divergente), E (home alheio).

## Sumário
- Critical: 0
- **High: 1** (SEC-007)
- Medium: 7 (SEC-001, 002, 004, 005, 006, 009, 010)
- Low: 4 (SEC-003, 008, 011, 012)

## Resposta aos 8 riscos do Architect

| # | Risco | Sev. | Decisão / requisito | Muda ADR? |
|---|---|---|---|---|
| 1 | TOCTOU lstat→uso | Medium | **Exigir** abordagem por fd (SEC-001): abrir o home UMA vez com `O_DIRECTORY\|O_NOFOLLOW`, validar com `fstat` no fd e fazer toda E/S relativa a ele (`dir_fd`). `lstat`+caminho sozinho **não basta**. | Sim |
| 2 | Pais symlinkados | Low | **Aceitar** e documentar (SEC-003). Validar só o componente final; `/home`→`/var/home` e `~` em mount são legítimos. | Sim (Consequências) |
| 3 | `load_env_file` vs home symlink | Medium | **Alinhar** (SEC-004): o runtime abre o home com o mesmo helper; home symlink/dono errado → `.env` ignorado com aviso fixo (não fatal). | Sim |
| 4 | Temporários/snapshot com segredo | Medium | SEC-005 (O_EXCL, 0600 na criação, limpeza em `BaseException`, órfãos, fsync) + SEC-007 (traceback). | Parcial |
| 5 | Falha de rollback / traceback | Medium + **High** | SEC-006 (rollback pré-alocado, msg fixa) e SEC-007 (**locals do Typer vazam segredos**, ver abaixo). | Sim |
| 6 | `.env` não-UTF-8 | Low | SEC-008. | Não |
| 7 | Home pré-existente | Medium | **Dono ≠ uid → recusar. Dono = uid com bits frouxos → `fchmod(fd, 0700)` + aviso** (SEC-002). Nunca `chmod` em `config_path.parent` externo. | Sim |
| 8 | `repos/`, `state.db` | Medium | A premissa "recusa cobre o home inteiro por construção" é **falsa**: validar o home não valida seus filhos. SEC-009. | Sim |

## Achados / Requisitos de Segurança

Cada requisito deve virar teste (T = teste sugerido). Numeração local à task 005.

### [SEC-001] Home validado e usado por file descriptor — Medium
- **Categoria:** CWE-367 (TOCTOU), CWE-59 (symlink following) · Risco 1.
- **Requisito:** `open_home()` abre `home_dir()` com `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`; `ELOOP`/`ENOTDIR` (symlink, dangling, não-dir) → `SetupError` fixo; `fstat` no fd valida `S_ISDIR` e `st_uid == os.getuid()`. Se não existe: `mkdir(mode=0o700)` e reabrir pelo mesmo caminho com o mesmo open (nunca confiar no retorno do mkdir). Todas as operações subsequentes (ler `.env`, criar temporários, `replace`, `unlink`, `fsync`) usam `dir_fd=` com nomes simples, sem caminho absoluto. Exigir `os.replace in os.supports_dir_fd` (e `os.open`, `os.unlink`); sem suporte → `SetupError` (fail-closed; Windows já não é suportado).
- **Mensagem fixa:** `"{path} é um link simbólico ou não é um diretório seu; aponte CVE_AGENT_HOME para o destino real"` (só caminho, nunca conteúdo).
- **Testes:** symlink para dir; symlink dangling; arquivo regular no lugar do home; troca por symlink **entre** a validação e a gravação (monkeypatch de `os.open`/hook no `fstat` que substitui o diretório por symlink) → nenhum arquivo aparece no alvo do link; `tempfile.mkstemp` não é mais usado (não suporta `dir_fd`): nome via `secrets.token_hex` + `O_CREAT|O_EXCL|O_NOFOLLOW`.
- **Status:** [x] Aberto

### [SEC-002] Dono e permissões do home; diretório externo do `config.yaml` — Medium
- **Categoria:** CWE-276/CWE-732 · Risco 7.
- **Requisito:** (a) home com dono ≠ uid → recusar (`fchmod` falharia e o dono alheio manteria controle). (b) dono = uid com `mode & 0o077` → `os.fchmod(fd, 0o700)` no fd + aviso fixo em stderr ("permissões do home corrigidas para 0700; se havia segredos, considere rotacioná-los"). Recusar seria hostil e não aumenta a segurança, pois o dono legítimo é o próprio usuário. (c) `fchmod` **só** no home. Quando `config_path.parent` ≠ home (opção `--config`): recusar symlink final e não-diretório, **sem** `chmod` e **sem** exigir dono (pode ser `/tmp`, projeto, `/etc`): ele guarda só `${VAR}`. (d) O ADR hoje diz "dono diferente" também para `config_path.parent`; isso quebraria `--config` legítimo e a ordem do fchmod abriria risco de alterar modo de diretório alheio.
- **Pais criados:** ao criar ancestrais ausentes, fazê-lo com modo 0700 (o `parents=True` usa 0777&~umask).
- **Testes:** home 0755 do uid → vira 0700 + aviso; home 0777 → idem; home de outro uid (monkeypatch `fstat`) → recusa; `--config` em dir externo 0755 não tem modo alterado; criação de ancestrais com 0700 sob `umask 000`.
- **Status:** [x] Aberto

### [SEC-003] Componentes pais symlinkados — Low (aceitar)
- **Decisão:** aceitar o resíduo. Registrar no ADR (Consequências) que só o último componente é validado. Impor que `CVE_AGENT_HOME` seja tornado absoluto com `os.path.abspath` (sem `realpath`) antes do uso, para mensagens/uso estáveis.
- **Teste:** `CVE_AGENT_HOME` relativo vira absoluto; pai symlink é aceito (teste documenta o comportamento).
- **Status:** [x] Aberto (Low — aceitação registrada aqui; não exige § Aceites de Risco)

### [SEC-004] Loader de runtime coerente com a política — Medium
- **Categoria:** CWE-59 · Risco 3. Impacto limitado (o arquivo já exige dono=uid, 0600, regular), mas a inconsistência deixa o runtime ler segredo através de home trocado enquanto o setup recusa.
- **Requisito:** `load_env_file` abre o `.env` via `open_home()` + `dir_fd` (mesmo helper). Home symlink/não-dir/dono errado → retorna `[]` com aviso fixo em stderr (`aviso: <home> ignorado (link simbólico ou dono inesperado)...`), **não** fatal. Demais componentes do runtime (config.yaml, state.db) ficam fora desta task, mas devem ser registrados como dívida (ver OM-SEC-2).
- **Decisão do usuário necessária** (muda comportamento para quem usa `~/.cve-agent` symlinkado via dotfiles): ver Pendências.
- **Testes:** home symlink → `.env` não carregado, aviso sem conteúdo, `environ` intacto; home legítimo → comportamento atual; os testes existentes de FIFO/modo/dono continuam verdes.
- **Status:** [x] Aberto

### [SEC-005] Temporários e snapshot — Medium
- **Categoria:** CWE-377, CWE-459, CWE-212 · Risco 4.
- **Requisito:**
  1. Temporário criado com `os.open(name, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0o600, dir_fd=)` + `os.fchmod(fd, 0o600)` (independe de umask), prefixo fixo `.cve-agent-tmp-`.
  2. `fsync(fd)` do temporário antes do `replace` e `fsync` do diretório depois (evita `.env` truncado/vazio após queda de energia, que perderia segredos).
  3. Limpeza em `finally` para **`BaseException`** (inclui `KeyboardInterrupt`), com `unlink(dir_fd=)` tolerante; falha de limpeza nunca mascara a exceção original nem imprime conteúdo.
  4. Órfãos (SIGKILL): no início do commit, remover `.cve-agent-tmp-*` regulares, do uid, mais antigos que 1 h (SHOULD); resíduo restante é 0600 e aceito.
  5. Snapshot do `.env` anterior mantido como `bytes` local, jamais em atributo de exceção, log ou `repr`; descartado (`del`) no `finally`. Python não zera memória: aceito.
- **Testes:** modo do temporário é 0600 sob `umask 000` e `umask 077`; colisão `O_EXCL` com symlink pré-plantado no nome → falha sem seguir; exceção simulada em `write`, `fsync`, `replace` e `KeyboardInterrupt` → nenhum `.cve-agent-tmp-*` sobra; `fsync` chamado (spy) antes do `replace`.
- **Status:** [x] Aberto

### [SEC-006] Rollback à prova de falha e sem vazamento — Medium
- **Categoria:** CWE-209/CWE-460 · Risco 5.
- **Requisito:** (a) o rollback **não pode depender de E/S nova que possa falhar** (ENOSPC, EMFILE): preparar o artefato de restauração **na fase prepare**. Preferência: guardar o `.env` anterior como hardlink `os.link(".env", tmp_bak, src_dir_fd=, dst_dir_fd=)` (mesmo inode, modo e dono preservados, rollback = `os.replace(tmp_bak, ".env")`); fallback: cópia 0600 pré-gravada. `.env` inexistente → rollback = `unlink`. (b) falha do rollback → `SetupError("estado possivelmente divergente: confira .env e config.yaml em <home>")` com `from None`; nunca interpolar `merged`, `body`, valores, nem `str(exc)` (errno/filename de `OSError` pode conter caminho; aceitável só o caminho do home). (c) falha original **sem** rollback bem-sucedido não deve ser relançada com contexto encadeado (`__context__` imprimiria a exceção original, que pode conter `filename`, mas nunca valores; ainda assim usar `from None`).
- **Testes:** `os.replace` do 2º arquivo falha → `.env` idêntico byte a byte ao anterior (e ao anterior inexistente → removido); falha também no rollback → `SetupError` com mensagem fixa; sentinela de segredo ausente em `str(exc)`, `repr(exc)`, `traceback.format_exception(...)` (inclui `__context__`/`__cause__`) e em `capsys`; rollback não chama `open`/`mkstemp` novos (spy).
- **Status:** [x] Aberto

### [SEC-007] Segredos vazam por traceback do Typer/Rich e por exceções fora de `SetupError` — **High**
- **Categoria:** CWE-209/CWE-532/CWE-200 · extensão dos riscos 4/5/6. **Novo (não levantado pelo Architect).**
- **Evidência:** `main.py:31` cria `typer.Typer(...)` sem `pretty_exceptions_show_locals=False`; o padrão do Typer é **mostrar variáveis locais** em tracebacks não tratados. `main.py:128-131` captura só `SetupError`. Em `_wizard`/`write_env_file` existem locais com segredos (`secrets`, `value`, `merged`, `body`, `raw`), e `OSError` (disco cheio, EACCES, `PermissionError` no `os.replace`), `ConfigError` (de `_load_base`→`load_raw`, cuja mensagem embute `exc` do YAML) e erros do `sqlite3` (`Database(...)`) **escapam** como exceção não tratada. Condição comum (disco cheio/permissão) → API keys e URL de webhook impressos no terminal, em logs de CI ou compartilhamento de tela. O requisito do ADR ("`from None`") **não** cobre isso: o Rich lê os frames, não a cadeia de exceções.
- **Requisito:** (a) `typer.Typer(..., pretty_exceptions_show_locals=False)` (preferível `pretty_exceptions_enable=False` para o app inteiro; ao menos para `setup`). (b) `run_wizard` converte `OSError`, `ConfigError`, `sqlite3.Error`, `UnicodeError` em `SetupError` de mensagem fixa (`"falha ao gravar a configuração em <home>; nada sensível foi exibido"`), com `from None`; **nenhuma** exceção não-`SetupError` sai de `setup` com segredo em frame. (c) Mensagens de `ConfigError` que citam `exc` do YAML não podem ser repassadas ao usuário no setup (passam por `_redact` + truncamento ou mensagem fixa).
- **Testes:** `assert app.pretty_exceptions_show_locals is False` (ou `pretty_exceptions_enable is False`); com segredo sentinela em `secrets` e `os.replace` levantando `OSError(ENOSPC)`, `run_wizard` levanta `SetupError` e o sentinela não aparece em `str`, `repr`, `format_exception`, `capsys`; idem para `ConfigError` com YAML inválido contendo o sentinela e `sqlite3.OperationalError` em `Database(...)`. Teste de guardrail determinístico: grep/AST de que nenhum `typer.Typer(` fica sem a flag.
- **Status:** [x] Aberto — **bloqueia o release da task; mitigação (não aceite) esperada**

### [SEC-008] `.env` não-UTF-8 e leitura limitada — Low
- **Categoria:** CWE-209/CWE-400 · Risco 6.
- **Requisito:** `os.fdopen(fd, encoding="utf-8", errors="strict")` na leitura e `"w", encoding="utf-8"` na escrita. `except UnicodeDecodeError` **separado** de `OSError`; aviso fixo `aviso: <path> ignorado (não é UTF-8 válido); recrie com cve-agent setup` (nunca `str(exc)`/`repr(exc)`, que contêm bytes e posição). No merge do setup → `SetupError` (nunca sobrescrever ilegível). Limitar a leitura a 64 KiB (`fstat.st_size` e `read(n+1)`); maior → ignorar com aviso fixo (arquivo gigante no callback global da CLI = DoS). Caminhos exibidos em avisos: `shlex.quote` no comando sugerido (`chmod 600 {path}`) e escape de caracteres de controle do caminho.
- **Testes:** bytes `\xff\xfe` e `\x80` → `[]`, stderr contém caminho e não contém os bytes/`'utf-8'`/`codec`; arquivo > 64 KiB → ignorado; merge com não-UTF-8 → `SetupError` e arquivo intacto; caminho com espaço/`;` aparece quotado no `chmod`.
- **Status:** [x] Aberto

### [SEC-009] Filhos do home (`repos/`, destino do clone, `state.db`, leitura do `config.yaml`) — Medium
- **Categoria:** CWE-59/CWE-61 · Risco 8. A recusa de symlink no home **não** protege os filhos.
- **Requisito:** (a) `repos/`: criar/abrir com o mesmo helper (`O_NOFOLLOW`, `S_ISDIR`, dono); symlink → `SetupError`. (b) `clone_repo`: `dest` já existente deve ser diretório real (lstat) e não symlink; hoje `(dest/.git).exists()` segue links e devolve um diretório arbitrário como "clone" confiável, em que o agente depois roda git/IA. (c) **Colisão de nome**: `<owner>-<repo>` é ambíguo (`a-b/c` e `a/b-c` → `a-b-c`), então um clone "reutilizado" pode ser de outro repositório; exigir que `git -C dest remote get-url origin` corresponda ao slug, **ou** usar `repos/<owner>/<repo>` (decisão do Architect; preferir a verificação do remote para não migrar clones existentes). (d) `state.db`: antes de `Database(...)`, `lstat` recusa symlink (inclusive dangling: o SQLite criaria o arquivo no alvo do link); `-wal`/`-shm` idem. (e) `_load_base`/`load_raw` do setup lê `config.yaml` via open seguro (`O_NOFOLLOW`, `S_ISREG`, dono, limite de tamanho): hoje um `config.yaml` symlink é lido e seu conteúdo reaparece regravado no novo `config.yaml`.
- **Testes:** `repos/` symlink → erro; `dest` symlink para dir com `.git` → erro; `a-b/c` vs `a/b-c` não reutilizam o clone um do outro; `state.db` symlink dangling → erro e alvo **não** criado; `config.yaml` symlink → erro sem ecoar conteúdo.
- **Status:** [x] Aberto

### [SEC-010] Segredos digitados vazam para subprocessos via `os.environ` — Medium
- **Categoria:** CWE-526/CWE-200. **Novo.**
- **Evidência:** `_secret()` faz `os.environ[var] = value`; `run_cmd(..., env=None)` herda o ambiente inteiro. A chave de API é digitada no passo 2 e, no passo 3, `gh repo clone`, `git clone` e `git symbolic-ref/branch` (este com `cwd` num repositório local arbitrário, cuja config pode acionar `core.fsmonitor`/hooks) rodam com o segredo no ambiente.
- **Requisito:** não escrever segredos digitados em `os.environ`. Mantê-los num `overlay` local usado por `expand_env`, `_send_test` e `validate_webhook_url`; `_redact` recebe o overlay explicitamente. Subprocessos do setup rodam com `env` sem as chaves de `ENV_ALLOWLIST` digitadas na sessão (as exportadas pelo usuário antes continuam como estão; `gh` pode precisar de `GITHUB_TOKEN`).
- **Testes:** `monkeypatch` de `run_cmd` captura `env`/ambiente: após `_secret`, nenhum valor sentinela em `os.environ` nem no `env` dos subprocessos; `_redact` ainda mascara o sentinela; `sender` ainda recebe config expandida com a URL.
- **Status:** [x] Aberto

### [SEC-011] Ordem do commit e DB — Low
- **Requisito:** `Database(default_db_path())` (criação do SQLite) executa na fase **prepare** (antes dos `replace`), para que falha nele não ocorra após a config já ter sido trocada. Atualização do `.env` antes do `config.yaml` mantida (resíduo: só chaves extras).
- **Teste:** `Database` levanta → `.env` e `config.yaml` permanecem inalterados.
- **Status:** [x] Aberto

### [SEC-012] `parse_repo_ref`/P4 — Low
- **Requisito:** remover exatamente um `.git`/barra final em código; resultado terminando em `.git` (case-insensitive) → `SetupError` (decisão do Architect, **endossada**: evita nome de destino ambíguo e diretório `owner-repo.git`). Aplicar a normalização antes de `ref.slug`, de `clone_repo` e do `gh repo clone`. Rejeitar `.` e `..` isolados também no repo/owner (hoje só `..`).
- **Testes:** `repo`, `repo.git`, `repo.git.git` (erro), `repo.GIT.git`, `repo.gitx`, `repo/`, SSH, short, `.`/`..`.
- **Status:** [x] Aberto

## Aceites de Risco
nenhum (SEC-003 é Low e aceito por decisão técnica descrita acima; não exige procedimento de Critical/High).

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-SEC-1]** Antipadrão "`typer.Typer(` sem `pretty_exceptions_show_locals=False` num CLI que manipula segredos" → **Guardrail sugerido:** teste que percorre o AST de `src/` e falha se existir `typer.Typer(` sem a flag; mais teste sentinela de segredo em `format_exception` · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-SEC-2]** Extrair `open_home()`/`secure_read()`/`secure_replace()` para módulo único (`cve_agent/securefs.py`) usado por setup, loader e (em task futura) `config.load_raw`/`Database`/`init` (hoje `init` usa `path.write_text` e `mkdir` por caminho, sem validação) → **Guardrail sugerido:** teste/ruff custom (regra `flake8-forbidden`/grep em CI) proibindo `Path.read_text`/`write_text`/`os.chmod(` por caminho em módulos que tocam o home · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-SEC-3]** `pip-audit` no `dependency-lock` da CI local (typer/rich/pyyaml) · **Decisão do usuário:** [ ] Pendente

## Recomendação ao Architect / Tech Lead sobre o ADR 001
**Aceitar o ADR condicionado a uma revisão (rev. 2) que incorpore**: (1) protocolo por fd/`dir_fd` no lugar de "`lstat` + caminho" (SEC-001, SEC-005); (2) política de dono/permissões distinta para home e para `config_path.parent` externo (SEC-002); (3) loader de runtime alinhado (SEC-004, depende de decisão do usuário); (4) rollback pré-alocado por hardlink/cópia na fase prepare (SEC-006); (5) corrigir a premissa "o home inteiro é coberto": acrescentar a validação de `repos/`, destino do clone, `state.db` e leitura do `config.yaml` (SEC-009); (6) nova seção "Tratamento de erros/exceções" com SEC-007 e SEC-010. A decisão central (recusar symlink e gravar em duas fases) está correta e não muda. Com a rev. 2, status passa a **Aceita**; sem ela, o planejamento do TL não deve partir do texto atual, pois ele prescreve `lstat`+caminho (TOCTOU) e deixaria SEC-007 de fora.

## Pendências de decisão do usuário (segurança: proibido assumir)
1. **SEC-004:** home `~/.cve-agent` symlinkado (dotfiles): o runtime passa a ignorar o `.env` com aviso (coerente com o setup, mas muda comportamento); alternativa: manter o runtime permissivo (risco Medium residual). Recomendado: alinhar.
2. **SEC-002:** home pré-existente do próprio usuário com bits frouxos: **corrigir para 0700 com aviso** (recomendado) ou recusar.
3. **SEC-009(c):** colisão `owner-repo`: verificar o `origin` do clone existente (recomendado, sem migração) ou migrar para `repos/<owner>/<repo>`.
4. **SEC-003:** ciência de que pais symlinkados são aceitos.
5. Critical/High: nenhum Critical; o único High (SEC-007) deve ser **mitigado**, não aceito. Se o Tech Lead quiser aceitá-lo, exige ciência explícita do usuário no chat (§ Aceite de Risco), o que **não** recomendo (correção barata).

## Decisão de Liberação
- [ ] Liberado para o join do Tech Lead
- [x] **Threat modeling concluído (pré-implementação):** ADR 001 aceitável após revisão (rev. 2). Requisitos SEC-001..012 passam a ser critérios de aceite da task 005 (CA-6). A liberação final da implementação ocorre na auditoria do fan-out de verificação (re-auditoria dos itens SEC-001..012).

---

## Re-auditoria de implementação (Iteração 2/3)

**Auditor:** security-specialist · **Data:** 2026-12-04 · **Iteração:** 2/3 (gate Security do fan-out de verificação)
**Escopo auditado (código real, working tree não commitado, branch `fix/005-hardening-setup-readme`):** `src/cve_agent/securefs.py` (novo), `src/cve_agent/setup_wizard.py`, `src/cve_agent/main.py`, `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, `.pip-audit-ignore`, `pyproject.toml`, `tests/` (guardrails). ADR 001 rev. 2 lido. Nenhum código foi alterado por este gate.
**Método:** leitura integral dos módulos acima + execução de ataques reais com `CVE_AGENT_HOME` temporário (scratchpad) + `scripts/audit-deps.sh` com `pip-audit` real (rede disponível) e com rede cortada. Suíte: `.venv/bin/python -m pytest -q` → **410 passed**; `ruff check` e `mypy src` limpos.

### Veredito por requisito

| SEC | Veredito | Evidência (código / experimento) |
|---|---|---|
| 001 fd por `dir_fd`, `O_NOFOLLOW` | ✅ | `securefs.py:24` (`_OPEN_DIR`), `:146-167` (`open_home`: open → `fstat` `S_ISDIR`+uid no fd), `:106-136` (`_open_final`: cria e **reabre**, dangling → erro), `:45-49` (fail-closed). Toda E/S posterior usa `dir_fd=` (`:257,321,337,370,412,469-482`). Ataque: home symlink e dangling → `SetupError`, alvo permanece vazio/inexistente. |
| 002 dono/permissão do home | ✅ | `:156-163`: dono ≠ uid recusa; bits frouxos → `fchmod(fd,0700)` + aviso fixo (home 0755 → 0700 comprovado). `open_dir_plain` (`:170-193`) sem `fchmod`/dono para `--config` externo. Ancestrais criados 0700 (`:100`). |
| 003 pais symlink (Low aceito) | ✅ | `home_path()` `:72-75` usa `abspath`, sem `realpath`; `_mkdir_ancestors` segue pais existentes (resíduo documentado). |
| 004 loader alinhado | ✅ | `setup_wizard.py:158-209`: `open_home(create=False, fix_mode=False)` + `secure_read(strict=False, forbid_mode_bits=0o077)`; symlink/dono → `[]` + aviso fixo sem conteúdo; nunca fatal; `environ` só recebe allowlist. 10 testes em `test_setup_loader.py`. |
| 005 temporários/snapshot | ✅ | `securefs.py:333-355`: `O_EXCL\|O_NOFOLLOW`, 0600 na criação + `fchmod`, `fsync`, limpeza em `BaseException`. Experimento sob `umask 0`: `.env` 0600, home 0700, nenhum `.cve-agent-tmp-*` sobra após `KeyboardInterrupt` no 2º `replace`. Órfãos `:377-392` (regulares, uid, >1 h). Snapshot só em `bytes` local descartado (`:422`). |
| 006 rollback sem E/S nova e sem vazamento | ✅ (nota Low SEC-016) | `:395-434` hardlink com conferência `st_dev/st_ino` e fallback de cópia pré-gravada; rollback = `os.replace(bak,.env)`/`unlink` (`:478-482`). Experimento: falha do 2º `replace` → `.env` idêntico ao anterior, mensagem `falha ao gravar o config.yaml; .env restaurado`; falha também do rollback → `estado possivelmente divergente...`; sentinela **ausente** do `format_exception` completo nos dois casos (`from None`). |
| 007 (High) traceback/locals | ✅ mitigado | `main.py:31-36` (`pretty_exceptions_enable=False` + `show_locals=False`); `setup_wizard.py:593-610` converte `SecureFsError` e **toda** `Exception` em `SetupError` de mensagem fixa **fora** dos handlers (sem `__context__`/`__cause__`); `_fixed_failure` `:581-590` só classe + nome simbólico do errno. `KeyboardInterrupt/Abort/Exit` passam. Teste AST `test_typer_ast.py` (CA-11). |
| 008 UTF-8 / limite | ✅ (achado novo Low SEC-014) | `secure_read` `:239-304`: `UnicodeDecodeError` separado, limite `max_bytes+1`, `O_NONBLOCK` + `S_ISREG` (FIFO recusado; comprovado), aviso fixo, `shlex.quote` (`quote_path`). Merge com `.env` ilegível → erro, nunca sobrescreve (`_merge_env`). |
| 009 filhos do home | ✅ | Experimentos via `run_wizard`: `state.db` dangling → recusado, alvo **não** criado; `state.db-wal` idem (`_check_state_files` `setup_wizard.py:277-282`, inclui `-wal/-shm/-journal`); `repos/` symlink → recusado; `repos/o-r` symlink → recusado; `config.yaml` symlink → recusado e alvo intacto. Colisão: reuso só com `origin` igual (`:285-311`, `.git` real via `fstatat`). Resíduo Low: `gh/git clone` recebe `dest` por caminho após fechar o fd (mesmo uid, fora do modelo). |
| 010 segredos fora de `os.environ`/subprocessos | ✅ | `_secret` `:484-495` grava só no overlay; `_effective_env` `:498`; `_proc_env` `:261-263`. Experimento com `ANTHROPIC_API_KEY` exportada: `gh auth status` e `gh repo clone` recebem apenas `GITHUB_TOKEN` entre as chaves da allowlist. |
| 011 `Database` no prepare | ✅ | `:780-795`: `prepare_db` roda como `before_commit` (após `_check_state_files`, antes de qualquer `replace`); ramo sem segredos `:801-804` idem. |
| 012 `parse_repo_ref` | ✅ | `:227-250`: remove exatamente um `.git` (case-insensitive), segundo → erro; `.`/`..` já não casam em `_NAME` (não pode começar por `.`) e há checagem explícita. |

### Pontos obrigatórios solicitados

1. **Ambiente dos subprocessos (SEC-010).** `_proc_env` é mais estrito que o requisito (remove também as chaves exportadas pelo usuário e as carregadas do `.env` pelo callback global). `GITHUB_TOKEN` restante é **aceitável**: `gh` o exige e é o menor privilégio viável para clone. Os comandos `git` com `cwd` em repositório arbitrário (`symbolic-ref`, `branch --show-current`, `remote get-url`) não executam hooks, `fsmonitor` nem credential helper (testei com repo hostil com `core.fsmonitor`/`core.sshCommand`: nada executou). Recomendação Low (SEC-017b): remover `GITHUB_TOKEN` do env dos comandos `git` puros e mantê-lo só em `gh`. Não bloqueia.
2. **Acréscimos do G6 (`forbid_mode_bits`/`InsecureModeError`, `open_child_dir`).** Sem TOCTOU nem regressão: `forbid_mode_bits` é avaliado no `fstat` do **mesmo fd** já aberto com `O_NOFOLLOW` (`:270`), sem nova consulta por caminho. `open_child_dir` (`:196-225`): `open` com `O_NOFOLLOW\|O_DIRECTORY` relativo a `dfd`, `mkdir(dir_fd=)` que não segue link e trata `FileExistsError` (dangling plantado entre os dois passos) como recusa, reabre com o mesmo open, valida dono no fd, no máximo 2 tentativas. `InsecureModeError` herda de `SecureFsError`, então o `except SecureFsError` genérico continua cobrindo-o; no loader ele tem tratamento próprio com aviso fixo. Aprovados.
3. **Desvio de D13 (`pip-audit --strict --no-deps --disable-pip -r <pins>`, excluindo `cve-agent`).** Atende ao CA-13 e ao espírito (audita exatamente as versões instaladas, inclusive transitivas, sem resolução na rede; excluir o projeto editável é necessário porque o `--strict` falharia por pacote fora do PyPI). **Falha fechada comprovada:** sem `pip-audit` → exit 3; exceção expirada → exit 2; cache vazio + proxy morto → `audit-deps: FALHA - nao foi possivel auditar` exit 4; execução real → `No known vulnerabilities found`, exit 0. **Injeção:** não há. O shell só recebe argv por array (`args+=`; `"${args[@]}"`), o `audit_ignore.py` valida cada linha por regex ancorada e só imprime o ID casado (nunca o motivo); testei `CVE-2099-0001; rm -rf x expira...` (rejeitado, exit 2) e `... x; $(touch /tmp/pwn) \`id\`` (motivo ignorado, `/tmp/pwn` não criado). Ressalvas Low (SEC-017a/c/d, abaixo). O texto da D13 do ADR ("`pip-audit --strict` sobre o ambiente") deve receber nota do desvio (documentação, não segurança).
4. **Tentativas de quebra.** Symlink em home/`repos`/`dest`/`config.yaml`/`state.db`(+`-wal`) → todos recusados sem tocar o alvo; FIFO em `.env` → recusado sem bloquear; `.env` symlink → recusado, alvo intacto; umask `000` → 0600/0700; rollback (falha no 2º `replace`, falha também no rollback, `KeyboardInterrupt`) → consistente, sem temporário órfão, sem sentinela em `str/repr/format_exception`; `os.environ` limpo. Dois achados menores: SEC-014 e SEC-015 abaixo.
5. **`approval.key` (`approvals/tokens.py:14-26`) — classificação: Medium (SEC-013), pré-existente, fora do escopo da 005.** Lê por caminho: `path.exists()`/`stat()`/`read_text()` seguem symlink; checa só `mode & 0o077` (sem dono, sem `S_ISREG`: FIFO bloqueia a leitura); `bytes.fromhex` aceita chave vazia/curta (HMAC com chave fraca); criação usa `O_EXCL` sem `O_NOFOLLOW`; `home.chmod(0o700)` por caminho. Exploração: precisa de escrita no diretório do home por outro uid (home pré-existente frouxo/compartilhado, antes do `setup`/`Database` o corrigirem) ou symlink de ferramenta de dotfiles; o impacto é forjar tokens de aprovar/negar (bypass da aprovação humana de `auto_pr`). Condição improvável e mitigada na prática pelo `setup` (home 0700) → Medium, não High; **a rubrica manda subir um nível em caso de dúvida: se o usuário considerar `CVE_AGENT_HOME` em diretório compartilhado um cenário realista, trate como High na task 008.** Nenhuma **outra** violação equivalente não registrada encontrada: o `grep` por `read_text/write_text/chmod/os.open/mkdir/Database(` em `src/` só acha `config.py:170` (`load_raw`), `main.py:61-67,101` (`init`/`add-repo`, só `${VAR}`, sem segredo), `database.py:67-73` (`state.db` por caminho, `Path.chmod` segue link; SQLite segue symlink em runtime), `runtime.py:76` e `tokens.py`, todos já classificados em `KNOWN_DEBT` de `tests/test_securefs_guardrail.py:28-34` (o teste `test_modulos_que_tocam_o_home_estao_classificados` impede módulo novo sem classificação). Fora do home do cve-agent e não registrado: `sandbox.py:77-85` (copia `~/.claude/.credentials.json` por `shutil.copyfile`, que segue symlink, para diretório 0700 e depois `chmod`; Info, inclua na 008). `worktree.py`/`api_runner.py` operam no worktree do repo alvo, fora do escopo de segredos do home.

### Achados novos (todos fora de bloqueio)

| ID | Sev. | Descrição | Recomendação |
|---|---|---|---|
| SEC-013 | **Medium** | `approval.key` por caminho (acima). Pré-existente; usuário já decidiu abrir a task 008. | Task 008 (P2): `securefs.open_home` + `secure_read(require_owner, forbid_mode_bits=0o077)` + `create_tmp`/`O_EXCL`, exigir 32 bytes. |
| SEC-014 | Low | `_BAD_VALUE` (`setup_wizard.py:67`) só rejeita `\x00\r\n'`, mas `_parse_env` usa `str.splitlines()` (`:108`), que também quebra em `\x0b \x0c \x1c-\x1e \x85    `. Comprovado: segredo `ab cd` gravado como uma linha é relido como `'ab` (valor truncado e carregado no ambiente; também com `\x85`, `\x0b`, `\x1c`). Sem vetor de injeção (valor digitado pelo próprio usuário), mas corrompe credencial silenciosamente. | Rejeitar `[\x00-\x1f\x7f\x85  ]` em `_BAD_VALUE` ou dividir só por `"\n"`. Teste de ida e volta. |
| SEC-015 | Low | `CVE_AGENT_HOME=""` (variável definida e vazia): `home_path()` faz `abspath("")` = diretório corrente; o setup faria `fchmod 0700` no CWD e gravaria `.env` nele. Sem exposição entre usuários. | Tratar vazio como não definido (`os.environ.get(...) or default`) em `home_path` e `config.home_dir`. |
| SEC-016 | Low | Em "estado possivelmente divergente" o artefato de rollback (`.cve-agent-tmp-*`, 0600) é preservado (`keep_bak`), mas a mensagem não o cita e `remove_orphans` o apaga após 1 h, descartando a única cópia do `.env` anterior. | Citar o nome do artefato na mensagem ou excluí-lo da limpeza de órfãos enquanto houver divergência. |
| SEC-017 | Low | `audit-deps.sh`: (a) o cache HTTP do `pip-audit` pode servir resposta antiga e dar "OK" sem rede (comprovado: proxy morto + cache populado → exit 0; com cache vazio falha fechado exit 4); (b) `pip-audit` vem do `PATH` e as versões do `$PYTHON`/`python3`, podendo auditar ambiente diferente do da ferramenta; (c) `grep -qi "known vulnerabilit"` casa também "No known vulnerabilities found", então rc≠0 com essa frase vira exit 1 em vez de 4 (rótulo, continua falhando); (d) `\d` do regex aceita dígitos Unicode no ID (inofensivo, vai por argv). | Passar `--cache-dir` descartável por execução; derivar o `pip-audit` de `"$py" -m pip_audit`; casar a frase de vulnerabilidade pelo formato de tabela; `re.ASCII`. |

Sumário da Iteração 2: **Critical 0 · High 0 · Medium 1 (SEC-013, pré-existente, fora do escopo) · Low 5 (SEC-014..017 + resíduos 009/017b)**. Nenhum achado Critical/High; nada foi aceito por este gate (a § Aceites de Risco permanece "nenhum").

### Oportunidades de Melhoria (Insumo Compound — iteração 2)
- **[OM-SEC-4]** Antipadrão "formato de serialização com validador e parser divergentes (`_BAD_VALUE` vs `splitlines`)" → **Guardrail sugerido:** teste de propriedade de ida e volta (`_render_env` → `_parse_env`) sobre todos os caracteres de controle/Unicode de quebra · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-SEC-5]** Migrar `approvals/tokens.py`, `database.py`, `config.load_raw` e `init` para `securefs` e mover de `KNOWN_DEBT` para `HOME_MODULES`; endurecer o guardrail AST para proibir `os.open(` sem `dir_fd=` fora de `securefs` (task 008) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-SEC-6]** Tornar `audit-deps.sh` hermético (cache descartável e `python -m pip_audit` do mesmo interpretador) e plugá-lo no `dependency-lock` · **Decisão do usuário:** [ ] Pendente

### Decisão de Liberação (Iteração 2/3)
- [x] **LIBERADO para o join do Tech Lead** para o escopo da task 005 (SEC-001..012 mitigados e verificados no código; CA-2,3,4,7,8,9,11,12,13 atendidos do ponto de vista de segurança). Sem Critical/High abertos; SEC-007 (High) **mitigado**, não aceito.
- [ ] Bloqueado
- Pendências para o Tech Lead/usuário (não bloqueiam): (1) SEC-013 vira a task 008 (decisão do usuário já tomada; reavaliar para High se `CVE_AGENT_HOME` compartilhado for cenário real); (2) SEC-014 e SEC-015 são correções baratas, podem entrar agora ou em P3; (3) registrar no ADR a nota do desvio de D13; (4) decidir OM-SEC-4..6.
