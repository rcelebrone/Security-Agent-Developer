# ADR 001 — Home do setup seguro (E/S por file descriptor) e gravação transacional de `.env` + `config.yaml`

- **Status:** Aceito (rev. 2) · **Data:** 2026-12-04 · **Task:** 005
- **Histórico:** rev. 1 (Proposta) prescrevia `lstat` + caminho; o threat modeling (`docs/todo/005-pendencias-pos-publicacao/security-review.md`, SEC-001..012) a tornou insuficiente (TOCTOU, traceback do Typer, env herdado). Rev. 2 incorpora os 12 requisitos e as decisões do usuário de 2026-12-04 (SEC-002/003/004/009c = recomendado; SEC-007 mitigar). A decisão central da rev. 1 (recusar symlink; gravar em duas fases) **não mudou**.
- **Contexto:** `cve-agent setup` grava segredos em `<home>/.env` e config em `config.yaml`. Hoje `chmod`/`read_text` seguem symlink (SEC-003 antiga), as duas gravações são independentes, o Typer imprime locals em traceback e `_secret` joga segredos em `os.environ`. Ver nó `setup-wizard-secrets`.

## Decisão

### D1. Protocolo por fd (SEC-001, SEC-003)
Novo módulo interno `src/cve_agent/securefs.py` (só stdlib; ver D11) com os primitivos abaixo. **`lstat`+caminho é proibido** para validar e depois usar.
- **Pré-requisito fail-closed:** `os.open`, `os.replace`, `os.unlink`, `os.link`, `os.mkdir` em `os.supports_dir_fd`; senão `SetupError` fixo (Windows não é suportado).
- **`open_home(create, fix_mode)`:** caminho = `os.path.abspath(home_dir())` (sem `realpath`; `CVE_AGENT_HOME` relativo vira absoluto). Abre **uma vez** com `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`. `ELOOP`/`ENOTDIR` (symlink, dangling, arquivo regular) e `EEXIST` no mkdir → `SetupError` fixo. `fstat` **no fd**: `S_ISDIR` e `st_uid == os.getuid()`. Inexistente e `create=True`: cria ancestrais ausentes um a um com `mkdir(0o700)`, cria o home com `0o700` e **reabre pelo mesmo open** (nunca confia no retorno do mkdir). Retorna o fd.
- **Mensagem fixa (só caminho sanitizado, nunca conteúdo):** `"{path} é um link simbólico ou não é um diretório seu; aponte CVE_AGENT_HOME para o destino real"`.
- **Toda E/S subsequente** (ler `.env`/`config.yaml`, criar temporário, `link`, `replace`, `unlink`, `fsync`) usa `dir_fd=` com **nomes simples** (sem `/`). Após `open_home`, trocar o diretório por symlink não redireciona nada: o fd continua apontando o diretório validado (teste da troca entre validação e gravação).
- `tempfile.mkstemp` deixa de ser usado (sem `dir_fd`).
- **Resíduo aceito (SEC-003, usuário ciente):** só o componente final é validado; pais symlinkados (`/home`→`/var/home`, `~` em mount) são aceitos. Atacante do mesmo uid com escrita em `~` está fora de escopo.

### D2. Política de dono/permissão (SEC-002)
- **Home** (`open_home(fix_mode=True)`, usado pelo setup): dono ≠ uid → recusar. Dono = uid com `mode & 0o077` → `os.fchmod(fd, 0o700)` **no fd** + aviso fixo em stderr ("permissões do home corrigidas para 0700; se havia segredos, considere rotacioná-los"). `fchmod` **somente** no home.
- **`config_path.parent` externo** (`--config`): `open_dir_plain(path, create)` — recusa symlink final (`O_NOFOLLOW`) e não-diretório; **sem** `fchmod` e **sem** exigir dono (pode ser `/tmp`, projeto, `/etc`; só guarda `${VAR}`). Se `st_dev/st_ino` forem iguais aos do home, reutiliza o fd do home. Ancestrais criados com `0o700`.
- Home em modo frouxo **não** é recusado (o dono legítimo é o próprio usuário).

### D3. Loader de runtime alinhado (SEC-004)
`load_env_file()` abre o home com `open_home(create=False, fix_mode=False)` e lê o `.env` via `dir_fd`. Home inexistente → `[]` silencioso. Home symlink/não-dir/dono errado → `[]` com aviso fixo em stderr (`aviso: <home> ignorado (link simbólico ou dono inesperado); ...`), **nunca fatal**. O loader **não** faz `fchmod` (leitura em runtime não muta permissões; as checagens do arquivo 0600/dono/regular permanecem). A assinatura `load_env_file(path, environ)` é mantida; com `path` explícito o diretório é `path.parent` sob a mesma política. Demais componentes de runtime (`config.load_raw`, `Database`, `init`) ficam fora desta task (dívida registrada).

### D4. Leitura segura e UTF-8 (SEC-008)
`secure_read(dfd, name, max_bytes=65536, require_owner)`: `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `fstat` (`S_ISREG`, dono, `st_size ≤ limite`), `read(limite+1)`; maior → ignorado com aviso fixo. Decodificação `utf-8` estrita; `except UnicodeDecodeError` **separado** de `OSError`; aviso fixo `aviso: <path> ignorado (não é UTF-8 válido); recrie com cve-agent setup` (nunca `str(exc)`/`repr(exc)`). No merge do setup, `.env` ilegível/não-UTF-8/gigante/FIFO → `SetupError` (nunca sobrescrever). Escrita sempre `utf-8`. Caminhos em avisos: caracteres de controle escapados; `shlex.quote` no `chmod 600 …`; no Rich, `escape()`.

### D5. Temporários (SEC-005)
Nome `.cve-agent-tmp-<secrets.token_hex(8)>`; `os.open(..., O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0o600, dir_fd=)` + `os.fchmod(fd, 0o600)` (independe de umask); `fsync(fd)` antes do `replace`; `fsync` do diretório depois (falha do fsync de diretório é tolerada: não desfaz o commit). Limpeza em `finally` para **`BaseException`** (inclui `KeyboardInterrupt`) com `unlink(dir_fd=)` tolerante — falha de limpeza nunca mascara a exceção original. No início do prepare, remove órfãos `.cve-agent-tmp-*` regulares, do uid e com mais de 1 h (best-effort). Snapshot/bytes do `.env` anterior ficam em variável local, nunca em atributo de exceção/log/`repr`, descartados no `finally`.

### D6. Gravação em duas fases com rollback pré-alocado (SEC-006, SEC-011)
**Prepare** (qualquer falha aqui não toca nos destinos):
1. `open_home(create=True, fix_mode=True)` e, se externo, `open_dir_plain` do pai do config; validar filhos (D8).
2. Ler o `.env` atual (D4) → `merged` → renderizar `.env` e `config.yaml` em memória.
3. **Artefato de rollback:** se `.env` existe, `os.link(".env", bak, src_dir_fd, dst_dir_fd, follow_symlinks=False)` (mesmo inode/modo/dono) e conferir `(st_dev, st_ino)` do `bak` contra o `fstat` do fd lido (divergiu → abortar). `OSError` no link (EPERM/EXDEV/ENOTSUP/EMLINK) → fallback: cópia 0600 pré-gravada (D5). `.env` inexistente → rollback será `unlink`.
4. Gravar `tmp_env` e `tmp_cfg` (D5; `tmp_cfg` no dir fd do config).
5. **`Database(default_db_path())` criado e fechado aqui** (SEC-011), após as checagens de `state.db` (D8).

**Commit** (ordem env → config mantida; só chaves extras no `.env` é o pior resíduo):
1. `os.replace(tmp_env → .env)` (falhou: nada mudou; limpar e abortar).
2. `os.replace(tmp_cfg → config)`; se falhar com **qualquer `BaseException`** → rollback: `os.replace(bak → .env)` ou `os.unlink(.env)`. **Rollback só usa `replace`/`unlink` de nomes já existentes — nunca `open`/criação nova.**
3. Falha no rollback → `SetupError("estado possivelmente divergente: confira .env e config.yaml em <home>")` com `from None`. Falha do commit com rollback ok → `SetupError` fixo de gravação (D7), `from None`. Nunca interpolar `merged`, `body`, valores ou `str(exc)`.
4. `finally`: `unlink` de `tmp_*`/`bak` remanescentes, fechar fds, `del` dos bytes.
Sem `secrets`: só o `replace` do config (atômico, sem rollback). `write_env_file(values, path)` permanece como API pública: wrapper do mesmo mecanismo (diretório de `path` sob a política de home).
Resíduo aceito: kill entre os dois `replace` (só chaves extras no `.env`; `bak` órfão 0600 limpo pela regra de órfãos).

### D7. Exceções e segredos (SEC-007 — High, mitigado)
- `typer.Typer(..., pretty_exceptions_enable=False, pretty_exceptions_show_locals=False)` (as duas flags; o traceback comum nunca mostra locals). Teste AST/grep: nenhum `typer.Typer(` em `src/` sem as flags.
- `run_wizard` converte `OSError`, `ConfigError`, `sqlite3.Error`, `UnicodeError`, `yaml.YAMLError` e, como segunda camada, qualquer `Exception` inesperada em `SetupError` de **mensagem fixa**: `"falha ao gravar/ler a configuração em <home> (<NomeDaClasse>[/<errno>]); nada sensível foi exibido"`, com `from None`. Só nome da classe e nome simbólico do errno; nunca `str(exc)`. `KeyboardInterrupt`/`typer.Abort` não são convertidos (propagam sem locals).
- `ConfigError` do YAML (`load_raw`/leitura do config) não é repassado: mensagem fixa com o caminho; em `_validate`, `ConfigError` → mensagem fixa (erros do pydantic seguem como hoje, `include_input=False`).

### D8. Filhos do home (SEC-009)
Todos relativos ao fd do home:
- (a) `repos/`: abrir/criar com `O_NOFOLLOW|O_DIRECTORY`, `S_ISDIR`, dono = uid; symlink → `SetupError`.
- (b) `clone_repo`: `dest` existente deve ser diretório real (`fstatat` sem seguir link), dono = uid, e `dest/.git` diretório real; symlink → `SetupError`. (Passar o caminho a `git`/`gh` é inevitável; o resíduo é TOCTOU de mesmo uid, fora de escopo.)
- (c) **Colisão `owner-repo`:** clone existente só é reutilizado se `git -C dest remote get-url origin` (via `run`, `env` explícito) normalizado (https/SSH, `.git` opcional, case-insensitive) igualar `owner/repo`; senão `SetupError` fixo ("o diretório <dest> pertence a outro repositório"). Sem migração de layout.
- (d) `state.db`, `state.db-wal`, `-shm`, `-journal`: `fstatat` sem seguir link; symlink (inclusive dangling) → `SetupError`, antes do `Database(...)`.
- (e) leitura do `config.yaml` no setup: `secure_read` (D4; limite 1 MiB; dono exigido só se estiver no home) + `yaml.safe_load` do texto lido; symlink → erro sem ecoar conteúdo. `config.py` não muda.

### D9. Segredos fora de `os.environ` e subprocessos (SEC-010)
`_secret` grava no `overlay` local (`secrets`), **nunca** em `os.environ`. `expand_env`, `validate_webhook_url`, `_send_test` e `_redact(text, env)` recebem `env = {**os.environ, **overlay}`. Todo `run_cmd` do setup passa `env` **explícito**: cópia de `os.environ` **sem** as chaves de `ENV_ALLOWLIST` exceto `GITHUB_TOKEN` (inclui as carregadas do `.env` pelo callback global; `gh`/`git` só precisam do token do GitHub). `_redact` continua mascarando o overlay.

### D10. `parse_repo_ref` (SEC-012)
Regex captura o nome **guloso** (`_NAME`) com `/` final opcional; normalização em código: remover **exatamente um** `.git` (case-insensitive) e a barra final; se o resultado ainda terminar em `.git` (case-insensitive) → `SetupError`; owner/repo vazios, `.` ou `..` → `SetupError`. Aplicada antes de `ref.slug`, `clone_repo` e `gh repo clone`, para URL, SSH e short. `repo`→`repo`, `repo.git`→`repo`, `repo.git.git` e `repo.GIT.git`→erro, `repo.gitx`→ok.

### D11. Módulo único `securefs` + guardrail (OM-SEC-2 → CA-12, aprovada pelo usuário em 2026-12-04)
- `src/cve_agent/securefs.py` é a **única** porta de E/S segura do home: `open_home`, `open_dir_plain`, `secure_read`, `create_tmp`, `commit_pair`/rollback, `fstatat_nofollow`, sanitização de caminho para avisos. Só stdlib; não importa de `setup_wizard` (sem ciclo).
- **Consumidores nesta task:** `setup_wizard.py` (setup + `load_env_file`). `main.py` continua importando `load_env_file` de `setup_wizard`.
- **Guardrail determinístico** (teste AST em `tests/`, sem rede): percorre os módulos que tocam o home (`setup_wizard.py` e demais consumidores listados numa constante do teste; `securefs.py` é isento por ser o implementador) e falha se encontrar chamada a `.read_text(`, `.write_text(`, `.read_bytes(`, `.write_bytes(`, `os.chmod(`, `Path.chmod`, `os.replace(`/`os.rename(` por caminho, `tempfile.mkstemp(`/`NamedTemporaryFile(` ou `shutil.copy*` com argumento de caminho. Leituras de arquivos que **não** são do home (ex.: `config.example.yaml`, `package.json` do repo alvo) precisam de allowlist explícita e justificada no teste (lista curta, revisada no Review).
- **Fora do escopo desta task (dívida):** adoção por `config.load_raw`, `Database`, `init`. O guardrail cobre só os módulos listados; ampliar a lista quando migrarem.

### D12. Teste AST do Typer (OM-SEC-1 → CA-11)
Teste determinístico percorre o AST de **todo** `src/` e falha se qualquer chamada `typer.Typer(`/`Typer(` não tiver o keyword `pretty_exceptions_show_locals` com literal `False`. Complementa D7 (que também fixa `pretty_exceptions_enable=False`, não exigido pelo AST). Mais um teste sentinela de segredo em `traceback.format_exception` (SEC-007).

### D13. `pip-audit` na trava de dependências (OM-SEC-3 → CA-13)
- **Natureza:** ferramenta de **desenvolvimento/CI local**, não dependência de runtime. Declarada como extra `dev` (`pip-audit`, faixa mínima) em `pyproject.toml`; o NFR "sem novas dependências" vale para o runtime. A mudança de manifesto/lockfile passa pelo `dependency-lock` (alteração autorizada por esta task).
- **Comando documentado:** `pip-audit --strict` sobre o ambiente instalado (runtime: typer, rich, pyyaml, pydantic, httpx, defusedxml, packaging), invocado por um wrapper versionado (`scripts/audit-deps.sh`) e referenciado na skill/uso do `dependency-lock` e no README (seção desenvolvimento).
- **Exceções:** CVE sem correção disponível só passa com entrada datada e justificada em arquivo versionado (`.pip-audit-ignore`, uma linha `ID  expira AAAA-MM-DD  motivo`) lido pelo wrapper (`--ignore-vuln`); entrada expirada volta a falhar. Sem exceção registrada, qualquer CVE conhecido → exit ≠ 0.
- **Teste/execução:** requer rede (PyPI/OSV), então **não** entra na suíte `pytest` (que deve rodar offline); evidência = saída real do comando em § Evidências. Um teste offline apenas valida que o wrapper existe, é executável e que o parser do `.pip-audit-ignore` rejeita linha sem motivo/expiração ou expirada.
- Falha de rede ≠ aprovação: o wrapper falha fechado (exit ≠ 0) e distingue "vulnerável" de "não consegui auditar".

## Rastreabilidade SEC → decisão
SEC-001: D1 · 002: D2 · 003: D1 (resíduo) · 004: D3 · 005: D5 · 006: D6 · 007: D7 · 008: D4 · 009: D8 · 010: D9 · 011: D6.5 · 012: D10 · OM-SEC-1 (CA-11): D12 · OM-SEC-2 (CA-12): D11 · OM-SEC-3 (CA-13): D13. Cada requisito mantém os testes sugeridos em `security-review.md` como critérios de aceite (CA-7).

## Alternativas consideradas
- `lstat`+caminho (rev. 1): rejeitada (TOCTOU; Security SEC-001).
- `realpath`/seguir symlink: rejeitada (política do usuário).
- Rename de diretório / journal / lock file: rejeitadas (complexidade, perde arquivos alheios, setup é interativo e single-user). Atomicidade perfeita entre dois arquivos é impossível em POSIX sem journal; resíduo descrito em D6.
- Rollback por regravação a partir de memória: rejeitada (E/S nova pode falhar justo no rollback; SEC-006). Hardlink do inode antigo preserva conteúdo/modo sem nova alocação.
- Manter `pretty_exceptions` com `show_locals=False` apenas: aceitável, mas desabilitar o Rich traceback também elimina a dependência de uma flag.

## Consequências
- Usuários com `~/.cve-agent` symlinkado (dotfiles): setup recusa; runtime ignora o `.env` com aviso; devem apontar `CVE_AGENT_HOME` ao destino real.
- Sem novas dependências. Linux/macOS apenas (`dir_fd`).
- `securefs.py` é novo componente interno (OM-SEC-1..3 aprovadas pelo usuário em 2026-12-04; ver D11-D13), com escopo de adoção limitado ao setup e ao loader.
- Dívida: runtime fora do loader (`config.load_raw`, `Database`, `init`) continua usando caminho; o guardrail D11 só cobre os módulos listados (registrada em `memories/architecture.md`).
- `pip-audit` entra como extra `dev` (D13): requer rede e fica fora da suíte offline.
- Tracebacks comuns (sem Rich) em todos os comandos da CLI.
