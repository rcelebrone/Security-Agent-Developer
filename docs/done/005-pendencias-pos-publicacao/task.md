# Task 005 — Pendências pós-publicação do repositório

**Tipo:** feature <!-- escopo reduzido na decomposição de 2026-12-04: P1 + P2–P4. P5 → task 006; P6/P7 → task 007. U1 é ação do usuário. -->
**Status:** 📦 entregue
**Prioridade:** P3 · **Branch:** fix/005-hardening-setup-readme · **Criada:** 2026-12-04
**Retomar em:** —
**Retro:** —

## Demanda
Registrada pelo usuário em 2026-12-04, ao fim das tasks 001–004 (repo publicado em
https://github.com/rcelebrone/Security-Agent-Developer, `main` @ 3cde8f4, versão 0.2.2):
"toma nota das pendencias para uma próxima task pois vou limpar a janela de contexto e voltar nessa task depois".
O PO deve refinar (Gate de Completude), priorizar e, se fizer sentido, decompor em tasks menores.

## Decomposição (decisão do usuário, 2026-12-04)
- **005 (esta):** P1 (README, rota docs) + P2–P4 (hardening do setup, com Security). U1 permanece ação do usuário.
- **006:** P5 — smoke automatizado do `install.sh` (`docs/todo/006-smoke-install-sh/`).
- **007:** P6 + P7 — re-verificação dos gates da 004 e decisão sobre OM-QA-1..3 / OM-REV-1..2 (`docs/todo/007-reverificacao-004-e-oportunidades/`).

## User Stories
- **US001** — Como novo usuário, quero copiar o bloco `git clone` do README sem editar placeholders.
- **US002** — Como usuário do setup, quero que `~/.cve-agent` e a gravação de `.env`/`config.yaml` sejam seguros e consistentes mesmo com symlink ou falha parcial.
- **US003** — Como usuário, quero aviso claro quando `.env` não for UTF-8 e nome de repo correto para `org/repo.git.git`.

## Gate de Completude (PO)
| # | Pergunta | Resposta |
|---|---|---|
| 1 | Escopo | Dentro: P1 (README: URL `https://github.com/rcelebrone/Security-Agent-Developer.git`, pasta `Security-Agent-Developer`); P2 SEC-003 (symlink em `~/.cve-agent` + gravação de `.env` e `config.yaml` sem estado inconsistente); P3 `.env` não-UTF8; P4 RV-8 `parse_repo_ref`. Fora: P5–P7 (tasks 006/007), U1 (usuário), CI remoto, deploy. |
| 2 | Comportamento esperado | P1: bloco de clone funciona copiado como está. P2: **(a)** se `~/.cve-agent` for symlink, o setup recusa com `SetupError` sem seguir o link e sem ecoar conteúdo; **(b)** `.env` e `config.yaml` são gravados de forma que falha em um não deixe o outro divergente (ambos aplicados ou nenhum alterado; rollback do primeiro se o segundo falhar). P3: leitura com `encoding="utf-8"`; arquivo inválido → aviso em stderr sem conteúdo e o arquivo é ignorado. P4: remove exatamente um sufixo `.git`; se o nome resultante ainda terminar em `.git`, `org/repo.git.git` é **recusado com `SetupError`** (decisão do usuário, 2026-12-04). `repo.git`→`repo`; `repo.gitx` ok. |
| 3 | Edge cases / resolvido | symlink dangling e symlink para diretório; falha simulada na 2ª gravação; `.env` com bytes inválidos; `repo.git`, `repo.git.git`, barra final, SSH, `..` (já recusado). Resolvido = testes cobrindo cada caso verdes + suíte completa verde + sem segredo em stdout/stderr. |
| 4 | Dependências externas | Nenhuma (filesystem local; sem APIs). |
| 5 | Regras de negócio | `memories/business.md` / `architecture.md`: segredos só em `~/.cve-agent/.env` (0600), `config.yaml` só com `${VAR}`; erros nunca incluem segredos (nó `setup-wizard-secrets`). |

**Premissas assumidas:** nenhuma
**✅ Ponto sensível confirmado (segurança/auth — proibido assumir):** o comportamento P2(a) (recusar symlink em `~/.cve-agent`) é a proposta do PO; **CONFIRMADO pelo usuário em 2026-12-04:** recusar symlink e abortar.

## Decisões de Segurança do Usuário (2026-12-04)
Em resposta ao threat modeling (`security-review.md`), o usuário escolheu "recomendado" em todas e pediu: "trate qlq ameaça":
- **SEC-004:** runtime alinhado ao setup — home symlinkado faz o `.env` ser ignorado com aviso (sem falha fatal).
- **SEC-002:** home do próprio usuário com bits frouxos → `fchmod 0700` com aviso; dono diferente do uid → recusar.
- **SEC-009(c):** colisão de nome em `repos/` resolvida verificando o `origin` do clone existente (sem migração de layout).
- **SEC-003:** ciente de que componentes pais symlinkados são aceitos (só o componente final é validado).
- **SEC-007 (High):** mitigar (não aceitar). **SEC-001..012:** todos entram no escopo da implementação.
- **Oportunidades OM-SEC-1..3** (teste AST do Typer, módulo `securefs`, `pip-audit`): **APROVADAS pelo usuário em 2026-12-04** ("pode incluir as 3 oportunidades") → entram no escopo como CA-11..CA-13. Ao fechar, compound as registra como guardrails.

## NFRs
- Sem PII; arquivos locais 0600; sem novas dependências; sem regressão de cobertura (`setup_wizard.py` hoje 88%).

## DoD (Critérios de Aceite)
- [x] **CA-1** (US001): Dado o README, quando o bloco de clone é copiado, então usa a URL real e `cd Security-Agent-Developer` (sem `<url-do-repositorio>`).
- [x] **CA-2** (US002): Dado `~/.cve-agent` como symlink, quando roda o setup, então falha com erro claro sem seguir o link nem vazar valores.
- [x] **CA-3** (US002): Dada falha na gravação de um dos arquivos, quando o setup termina, então `.env` e `config.yaml` permanecem consistentes (ambos novos ou ambos anteriores).
- [x] **CA-4** (US003): Dado `.env` não-UTF8, quando a CLI carrega, então emite aviso em stderr sem conteúdo e prossegue sem o arquivo.
- [x] **CA-5** (US003): Dado `org/repo.git.git`, quando `parse_repo_ref` roda, então levanta `SetupError`; `repo.git`→`repo` e `repo.gitx` são aceitos (URL, SSH e short).
- [x] **CA-6**: Suíte completa, lint e tipos verdes; Security libera (superfície: segredos).
- [x] **CA-7** (US002): Todas as ameaças **SEC-001..SEC-012** de `security-review.md` estão mitigadas, cada uma com teste automatizado do requisito; nenhum Critical/High aceito (SEC-007 **mitigado**, não aceito).
- [x] **CA-8** (US002): Erro inesperado (OSError, ConfigError, sqlite) durante o setup não imprime variáveis locais nem segredos (Typer sem `show_locals`; exceções convertidas em `SetupError` de mensagem fixa).
- [x] **CA-9** (US002): Segredos digitados não vão para `os.environ` nem são herdados por `gh`/`git` (overlay local).
- [x] **CA-10** (US002): ADR 001 revisado (rev. 2) e aceito antes do planejamento do TL.
- [x] **CA-11** (OM-SEC-1): Teste AST determinístico falha se existir `typer.Typer(` sem `pretty_exceptions_show_locals=False` em `src/`.
- [x] **CA-12** (OM-SEC-2): Módulo único `securefs` concentra a E/S segura do home (fd/`O_NOFOLLOW`/`dir_fd`); guardrail determinístico (teste AST/grep) proíbe `read_text`/`write_text`/`chmod` por caminho nos módulos que tocam o home.
- [x] **CA-13** (OM-SEC-3): `pip-audit` integrado à trava de dependências (`dependency-lock`) com comando documentado e execução registrada em Evidências; falha em CVE conhecido sem exceção registrada.

## Notas do Architect
**Gate validado:** `## Gate de Completude` escrito, Status `spec-aprovada`, política de symlink confirmada. Sem lacunas bloqueantes. Fast-track **não** aplicável (P2/P3 tocam § Superfícies Sensíveis: segredos e persistência).

**Referência normativa: ADR 001 rev. 2 — Aceito** (`docs/adr/001-setup-home-seguro-e-gravacao-transacional.md`). O ADR é a fonte única das decisões; o texto de design da rev. 1 (lstat+caminho, snapshot em memória) foi **descartado**. O TL planeja a partir do ADR, não destas notas.

**Impacto arquitetural (rev. 2):** novo módulo interno `src/cve_agent/securefs.py` (E/S segura do home por fd; só stdlib), consumido por `setup_wizard.py` (setup + `load_env_file`); `config.py` não muda. Sem integração nova. Dependência nova **somente de desenvolvimento**: extra `dev` `pip-audit` (D13), via `dependency-lock`. P1 é docs (README). Ajuste ao NFR "sem novas dependências": vale para o runtime.

**Mapa decisão → CA** (detalhes no ADR): D1 protocolo por fd/`dir_fd` (SEC-001/003) · D2 dono/permissão (SEC-002) · D3 loader alinhado (SEC-004) · D4 leitura UTF-8/limite 64 KiB (SEC-008) · D5 temporários (SEC-005) · D6 prepare/commit com rollback por hardlink e `Database` no prepare (SEC-006/011) · D7 exceções fixas + Typer sem locals (SEC-007, CA-8) · D8 filhos do home e colisão por `origin` (SEC-009) · D9 overlay de segredos + `env` explícito (SEC-010, CA-9) · D10 `parse_repo_ref` (SEC-012, CA-5) · D11 `securefs` + guardrail AST (CA-12) · D12 teste AST do Typer (CA-11) · D13 `pip-audit` (CA-13).

**Pontos de design que o TL deve refletir no checklist**
- Ordem sugerida: `securefs` + guardrail (D1/D2/D4/D5/D11) → commit transacional (D6) → loader (D3) → exceções/overlay/filhos (D7–D9) → `parse_repo_ref` (D10) → AST Typer (D12) → `pip-audit` (D13) → README (P1, rota docs, independente). Grupos de arquivos disjuntos podem rodar em paralelo (README; `parse_repo_ref`; D13).
- Sem nova decisão do usuário pendente; OM-SEC-1..3 aprovadas.
- Ampliações do Architect sobre o Security (sem contradição): loader não faz `fchmod`; `pretty_exceptions_enable=False` além de `show_locals=False`; `env` de subprocessos sem as chaves da allowlist (exceto `GITHUB_TOKEN`); `config.yaml` externo sem exigência de dono; limpeza de órfãos obrigatória best-effort; `Exception` inesperada também vira `SetupError` fixo (só classe/errno).
- Guardrail D11 e `pip-audit` precisam de allowlist/exceções versionadas e justificadas.

**NFRs:** performance sem meta (setup interativo); falha → abortar com erro apresentável e estado consistente; observabilidade = mensagens fixas em stderr sem segredo; custo/simplicidade: sem journal/lock (alternativas no ADR). Cobertura de `setup_wizard.py` (88%) não pode cair; `securefs.py` com cobertura alta (alvo ≥ 90%).

**Riscos para o 🔒 Security:** os 8 riscos originais foram respondidos em `security-review.md` e incorporados ao ADR rev. 2; a re-auditoria SEC-001..012 ocorre no fan-out de verificação.

**Dívida técnica:** SEC-003 e `.env` não-UTF8 (Task 002) passam a ser endereçadas por esta task; remover da dívida no compound. Nova dívida (registrada em `memories/architecture.md`): runtime fora do loader (`config.load_raw`, `Database`, `init`) ainda usa E/S por caminho; guardrail D11 cobre só os módulos listados.

**Bloqueantes:** nenhum. Liberado ao 👑 Tech Lead para planejamento (CA-10 atendido).

## Checklist de Implementação (TL)
**Planejado a partir do ADR 001 rev. 2 (Aceito).** Cada T00x segue TDD: escrever primeiro o teste indicado (vermelho), depois o código (verde). Tasks de um mesmo grupo rodam **em sequência** (mesmos arquivos); grupos da mesma onda rodam em paralelo (arquivos disjuntos). Sem push/deploy remoto. Guardrails: `ruff check .`, `ruff format --check .`, `mypy src`, `pytest --cov=cve_agent` (Developer roda a suíte completa no join de cada onda).

**Ondas:** W1 = G1 ∥ G2 ∥ G3 ∥ G4 ∥ G5 (5 subagentes) → W2 = G6 (depende G1, G5) → W3 = G7 (depende G6).
**Gargalos:** `securefs.py` (G1) antes de qualquer consumidor; `setup_wizard.py` é tocado por G5 (só região `parse_repo_ref`, W1) e depois **somente** por G6 (sequencial, W2) — por isso `parse_repo_ref` roda em W1 mas em grupo próprio, sem concorrer com G6.

### Grupo G1 — arquivos: `src/cve_agent/securefs.py` (novo), `tests/test_securefs.py` (novo) · depende de: —
- [x] **T001** [P1] `securefs`: pré-requisito fail-closed (`os.supports_dir_fd` para open/replace/unlink/link/mkdir), `open_home(create, fix_mode)` (D1/D2: `abspath` sem `realpath`; `O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC`; `fstat` no fd com `S_ISDIR` + dono; criação de ancestrais/home com `0o700` sob umask 000; `fchmod 0700` + aviso fixo só no home com dono=uid e bits frouxos; dono ≠ uid → recusa), `open_dir_plain(path, create)` (sem fchmod/sem exigir dono; reutiliza fd do home se mesmo `st_dev/st_ino`), `fstatat_nofollow`, sanitização de caminho para avisos (controle escapado; `shlex.quote` utilitário). **Teste primeiro:** symlink p/ dir, symlink dangling, arquivo regular no lugar, troca por symlink entre validação e gravação (nenhum arquivo no alvo do link), `CVE_AGENT_HOME` relativo→absoluto, pai symlinkado aceito (documenta SEC-003), home 0755/0777→0700+aviso, `fstat` dono alheio (monkeypatch)→recusa, `--config` externo 0755 mantém modo, ancestrais 0700 sob `umask 000`, `dir_fd` não suportado→`SetupError`. **Verifica:** `pytest tests/test_securefs.py -k "home or dir_plain or fstatat or sanitize"`. Cobre SEC-001/002/003, CA-2, CA-12.
- [x] **T002** [P1] `securefs.secure_read(dfd, name, max_bytes=65536, require_owner)` (D4): `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `fstat` (`S_ISREG`, dono, tamanho), `read(limite+1)`, `utf-8` estrito com `UnicodeDecodeError` separado de `OSError`, avisos fixos sem `str(exc)`. **Teste primeiro:** bytes `\xff\xfe`/`\x80`→indicador de inválido sem bytes/`utf-8`/`codec` em stderr; >64 KiB→ignorado com aviso; FIFO/symlink/não-regular→recusa; caminho com espaço/`;` quotado/escapado. **Verifica:** `pytest tests/test_securefs.py -k secure_read`. Cobre SEC-008, SEC-009(e), CA-4.
- [x] **T003** [P1] `securefs.create_tmp` + limpeza (D5): nome `.cve-agent-tmp-<token_hex(8)>`, `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` 0600 + `fchmod 0600`, `fsync(fd)`→`replace`→`fsync(dir)` (falha do fsync de dir tolerada), `finally` para `BaseException` com `unlink(dir_fd=)` tolerante, remoção de órfãos `.cve-agent-tmp-*` (regulares, do uid, >1 h, best-effort). **Teste primeiro:** modo 0600 sob `umask 000` e `077`; symlink plantado no nome→falha sem seguir; exceção em write/fsync/replace e `KeyboardInterrupt`→nenhum tmp sobra; spy de `fsync` antes do `replace`; órfão velho removido, novo preservado. **Verifica:** `pytest tests/test_securefs.py -k "tmp or orphan"`. Cobre SEC-005, CA-12.
- [x] **T004** [P1] `securefs.commit_pair` (D6): prepare (artefato de rollback por `os.link` com conferência `st_dev/st_ino` + fallback cópia 0600 pré-gravada; `.env` inexistente→rollback=`unlink`; `tmp_env`/`tmp_cfg`; **hook `before_commit` injetável** para o `Database(...)` do SEC-011) e commit (`replace` env→config; qualquer `BaseException` no 2º → rollback só com `replace`/`unlink` de nomes existentes; falha de rollback→`SetupError("estado possivelmente divergente: ...")` `from None`; `finally` limpa tmp/bak, fecha fds, `del` bytes). **Teste primeiro:** 2º `replace` falha→`.env` byte-idêntico (e removido se antes inexistente); falha também no rollback→mensagem fixa; sentinela de segredo ausente de `str/repr/format_exception` (incl. `__context__/__cause__`) e `capsys`; spy: rollback não chama `open`/criação; `link` com EPERM/EXDEV→fallback cópia; hook levanta→destinos intactos; `BaseException`/`KeyboardInterrupt` no commit→rollback. **Verifica:** `pytest tests/test_securefs.py -k commit` + `pytest tests/test_securefs.py --cov=cve_agent.securefs` (alvo ≥ 90%). Cobre SEC-006, SEC-011 (mecanismo), CA-3, CA-12.

### Grupo G2 — arquivos: `README.md`, `tests/test_readme.py` (novo) · depende de: —
- [x] **T005** [P2] README (P1): bloco `git clone https://github.com/rcelebrone/Security-Agent-Developer.git && cd Security-Agent-Developer`, sem `<url-do-repositorio>`; rota docs (exatidão vs código). **Teste primeiro:** `tests/test_readme.py` falha se existir `<url-do-repositorio>`, exige a URL real e `cd Security-Agent-Developer`. **Verifica:** `pytest tests/test_readme.py`. Cobre CA-1.
- [x] **T006** [P2] README: seção "Desenvolvimento" documentando `scripts/audit-deps.sh` (comando, `.pip-audit-ignore`, requer rede, fora do pytest, falha fechada). **Teste primeiro:** `tests/test_readme.py` exige menção a `scripts/audit-deps.sh` e `.pip-audit-ignore`. **Verifica:** `pytest tests/test_readme.py`. Cobre CA-13 (documentação).

### Grupo G3 — arquivos: `src/cve_agent/main.py`, `tests/test_typer_ast.py` (novo) · depende de: —
- [x] **T007** [P1] Typer sem locals (D7/D12): `typer.Typer(..., pretty_exceptions_enable=False, pretty_exceptions_show_locals=False)`. **Teste primeiro:** `tests/test_typer_ast.py` percorre o AST de **todo** `src/` e falha se alguma chamada `typer.Typer(`/`Typer(` não tiver `pretty_exceptions_show_locals=False` literal; teste do próprio detector com fonte sintética sem a flag (prova que falha); `assert app.pretty_exceptions_show_locals is False` e `pretty_exceptions_enable is False`. **Verifica:** `pytest tests/test_typer_ast.py tests/test_cli.py`. Cobre SEC-007(a), CA-11. (O sentinela de traceback com `format_exception` fica em T016.)

### Grupo G4 — arquivos: `pyproject.toml`, `scripts/audit-deps.sh` (novo), `scripts/audit_ignore.py` (novo), `.pip-audit-ignore` (novo), `tests/test_audit_deps.py` (novo) · depende de: —
- [x] **T008** [P2] Parser de exceções (D13): `scripts/audit_ignore.py` lê `.pip-audit-ignore` (`ID  expira AAAA-MM-DD  motivo`; rejeita linha sem motivo/expiração, malformada ou expirada; emite `--ignore-vuln` só das válidas). **Teste primeiro:** `tests/test_audit_deps.py` (offline, sem rede): linha válida→aceita; sem motivo→rejeita; sem data→rejeita; expirada→rejeita (relógio injetado); arquivo vazio→ok. **Verifica:** `pytest tests/test_audit_deps.py -k parser`. Cobre CA-13.
- [x] **T009** [P2] Wrapper + manifesto: `scripts/audit-deps.sh` (`pip-audit --strict`, falha fechada, distingue "vulnerável" de "não consegui auditar", usa `audit_ignore.py`), `.pip-audit-ignore` (vazio/comentado), extra `dev` de `pyproject.toml` ganha `pip-audit` (faixa mínima). **Passa pelo `dependency-lock`:** antes de editar o manifesto, executar a skill `dependency-lock` e registrar em § Decisões Técnicas que a alteração é a autorizada por D13 (somente extra `dev`; runtime inalterado; sem lockfile no repo); depois, reexecutar e colar o resultado em § Evidências. **Teste primeiro:** wrapper existe e é executável (`os.access`), shebang `bash`/`set -euo pipefail`, `pyproject` contém `pip-audit` **apenas** em `optional-dependencies.dev` e `[project].dependencies` permanece idêntica ao baseline. **Verifica:** `pytest tests/test_audit_deps.py`. Cobre CA-13.
- [x] **T010** [P2] Execução real do `scripts/audit-deps.sh` (instalar extra `dev`) e colar a **saída real** (ou o motivo de falha fechada por falta de rede) em § Evidências; CVE sem correção → entrada datada em `.pip-audit-ignore` com justificativa. **Verifica:** exit code do script registrado. Cobre CA-13. *Se sem rede no ambiente: registrar bloqueio e escalar ao TL (não aprovar sem evidência).*

### Grupo G5 — arquivos: `src/cve_agent/setup_wizard.py` (**apenas** `_GH_URL/_GH_SSH/_GH_SHORT`/`parse_repo_ref`/`RepoRef`), `tests/test_setup_wizard.py` (**apenas** testes `parse_repo_ref*`), `tests/test_parse_repo_ref.py` (novo) · depende de: —
- [x] **T011** [P1] `parse_repo_ref` (D10): regex gulosa com `/` final opcional; remover **exatamente um** `.git` (case-insensitive) e a barra; resultado ainda terminando em `.git` → `SetupError`; owner/repo vazios, `.`, `..` → `SetupError`; vale para URL, SSH e short, antes de `slug`/`clone_repo`/`gh repo clone`. **Teste primeiro** (parametrizado URL/SSH/short): `repo`→`repo`, `repo.git`→`repo`, `repo.git.git` e `repo.GIT.git`→erro, `repo.gitx`→ok, `repo/`→`repo`, `.`/`..`→erro; ajustar os testes existentes `test_parse_repo_ref_variants/rejects/short_strips_dot_git` se a regra os contradisser. **Verifica:** `pytest tests/test_parse_repo_ref.py tests/test_setup_wizard.py -k parse_repo_ref`. Cobre SEC-012, CA-5.

### Grupo G6 — arquivos: `src/cve_agent/setup_wizard.py`, `tests/test_setup_wizard.py`, `tests/test_setup_loader.py` (novo), `tests/test_setup_commit.py` (novo), `tests/test_setup_errors.py` (novo) · depende de: G1, G5 (execução **sequencial** T012→T017: mesmo arquivo)
- [x] **T012** [P1] Loader alinhado (D3/D4): `load_env_file(path, environ)` usa `securefs.open_home(create=False, fix_mode=False)` + `secure_read` (64 KiB, UTF-8); home inexistente→`[]` silencioso; home symlink/não-dir/dono errado→`[]` + aviso fixo `aviso: <home> ignorado (link simbólico ou dono inesperado); ...` (nunca fatal; **sem `fchmod`**); `.env` não-UTF-8/gigante→aviso fixo sem conteúdo e arquivo ignorado; `shlex.quote` no `chmod 600 …`; Rich `escape()`. **Teste primeiro** (`tests/test_setup_loader.py`): home symlink→`.env` não carregado, `environ` intacto, aviso sem conteúdo; `\xff\xfe`→`[]`, stderr com caminho e sem bytes/`utf-8`/`codec`; >64 KiB ignorado; caminho com espaço/`;` quotado; loader não muda o modo do home; testes existentes de allowlist/FIFO/modo/dono continuam verdes. **Verifica:** `pytest tests/test_setup_loader.py tests/test_setup_wizard.py -k "load_env or loader"`. Cobre SEC-004, SEC-008, CA-4.
- [x] **T013** [P1] Home e leitura no setup (D1/D2/D8e): o setup abre o home via `open_home(create=True, fix_mode=True)` e, se `--config` externo, `open_dir_plain`; `.env` atual lido por `secure_read` (ilegível/não-UTF-8/gigante/FIFO→`SetupError`, nunca sobrescrever); `config.yaml` lido por `secure_read` (1 MiB; dono exigido só no home) + `yaml.safe_load` do texto; `config.yaml` symlink→erro sem ecoar conteúdo; `ConfigError`/YAML inválido→mensagem fixa só com caminho. **Teste primeiro** (`tests/test_setup_commit.py`): setup com `~/.cve-agent` symlink→`SetupError` sem seguir o link nem ecoar valores; `config.yaml` symlink→erro sem conteúdo; merge com `.env` não-UTF-8→`SetupError` e arquivo intacto; `--config` externo não tem modo alterado. **Verifica:** `pytest tests/test_setup_commit.py -k "home or symlink or read"`. Cobre SEC-001/002/003/008/009(e), CA-2, CA-7.
- [x] **T014** [P1] Filhos do home (D8 a–d): `repos/` aberto/criado com `O_NOFOLLOW|O_DIRECTORY` + dono (symlink→`SetupError`); `clone_repo`: `dest` existente deve ser diretório real (`fstatat` sem seguir), dono=uid e `dest/.git` diretório real; **colisão `owner-repo`:** reutiliza só se `git -C dest remote get-url origin` (via `run`, **`env` explícito**) normalizado (https/SSH, `.git` opcional, case-insensitive) igualar `owner/repo`, senão `SetupError` fixo "o diretório <dest> pertence a outro repositório"; `state.db`/`-wal`/`-shm`/`-journal` por `fstatat` sem seguir (symlink, inclusive dangling→`SetupError`, alvo **não** criado) antes do `Database(...)`. **Teste primeiro:** `repos/` symlink→erro; `dest` symlink p/ dir com `.git`→erro; `a-b/c` vs `a/b-c` não reutilizam o clone um do outro; mesmo repo em outra grafia (SSH vs https, case)→reutiliza; `state.db` symlink dangling→erro e alvo não criado. **Verifica:** `pytest tests/test_setup_commit.py tests/test_setup_wizard.py -k "repos or clone or state_db"`. Cobre SEC-009(a–d), CA-7.
- [x] **T015** [P1] Commit transacional no setup (D5/D6/D7-parcial): `write_env_file(values, path)` (API pública mantida) e o commit do `run_wizard` usam `securefs.commit_pair`; `Database(default_db_path())` criado/fechado no **hook de prepare** (após checagens de `state.db`); sem `secrets`→só `replace` do config; avisos de permissão corrigida em stderr. **Teste primeiro:** 2º gravação falha (`os.replace` do config levantando `OSError`)→`.env` e `config.yaml` ambos anteriores (e `.env` removido se antes inexistente); `Database` levanta→`.env` e `config.yaml` intactos; falha no rollback→`SetupError` fixo `from None`; tmp/bak sem sobras após `KeyboardInterrupt`; modo 0600 do `.env` mantido; `write_env_file` rejeita injeção/chave desconhecida como hoje (testes existentes verdes). **Verifica:** `pytest tests/test_setup_commit.py tests/test_setup_wizard.py -k "write_env or commit or rollback or setup"`. Cobre SEC-005, SEC-006, SEC-011, CA-3, CA-7.
- [x] **T016** [P1] Exceções e segredos (D7/CA-8): `run_wizard` converte `OSError`, `ConfigError`, `sqlite3.Error`, `UnicodeError`, `yaml.YAMLError` e, em 2ª camada, qualquer `Exception` em `SetupError` de **mensagem fixa** `"falha ao gravar/ler a configuração em <home> (<Classe>[/<errno>]); nada sensível foi exibido"` com `from None` (só classe e nome simbólico do errno; nunca `str(exc)`); `KeyboardInterrupt`/`typer.Abort` propagam sem conversão; `_validate`: `ConfigError`→mensagem fixa (pydantic segue `include_input=False`). **Teste primeiro** (`tests/test_setup_errors.py`): segredo sentinela em `secrets` + `os.replace`→`OSError(ENOSPC)`; `ConfigError` com YAML inválido contendo o sentinela; `sqlite3.OperationalError` em `Database(...)`; `Exception` inesperada — em todos, sentinela ausente de `str`, `repr`, `traceback.format_exception` (incl. `__context__/__cause__`) e `capsys`; invocação via `CliRunner` do comando `setup` com falha forçada: saída/traceback sem sentinela e sem locals; `KeyboardInterrupt` não convertido. **Verifica:** `pytest tests/test_setup_errors.py`. Cobre SEC-007 (b,c), CA-8, CA-7.
- [x] **T017** [P1] Overlay de segredos e `env` explícito (D9/CA-9): `_secret` grava só no `overlay` local, **nunca** em `os.environ`; `expand_env`, `validate_webhook_url`, `_send_test`, `_redact(text, env)` recebem `env = {**os.environ, **overlay}`; todo `run_cmd` do setup (`gh repo clone`, `git clone`, `git symbolic-ref/branch`, `git remote get-url`) passa `env` explícito = cópia de `os.environ` **sem** as chaves de `ENV_ALLOWLIST` exceto `GITHUB_TOKEN` (inclui as carregadas do `.env` pelo callback global). **Teste primeiro:** monkeypatch de `run_cmd` captura `env`: após `_secret`, nenhum sentinela em `os.environ` nem no `env` dos subprocessos; chaves da allowlist (menos `GITHUB_TOKEN`) ausentes do `env` capturado mesmo se presentes em `os.environ`; `GITHUB_TOKEN` preservado; `_redact` ainda mascara o overlay; `sender` ainda recebe config expandida com a URL; testes existentes de webhook/API key verdes. **Verifica:** `pytest tests/test_setup_errors.py tests/test_setup_wizard.py -k "overlay or env or secret or webhook or api"`. Cobre SEC-010, CA-9, CA-7.

### Grupo G7 — arquivos: `tests/test_securefs_guardrail.py` (novo) · depende de: G6
- [x] **T018** [P1] Guardrail determinístico D11 (CA-12): teste AST sem rede sobre a constante `HOME_MODULES` (`setup_wizard.py` + consumidores; `securefs.py` isento) que falha em `.read_text(`, `.write_text(`, `.read_bytes(`, `.write_bytes(`, `os.chmod(`, `Path.chmod`, `os.replace(`/`os.rename(` por caminho, `tempfile.mkstemp(`/`NamedTemporaryFile(`, `shutil.copy*` com caminho; **allowlist curta e justificada** no próprio teste para leituras que não são do home (`package.json`/arquivos do repo alvo, `config.example.yaml`), revisada no Review; teste do detector com fonte sintética violadora (prova que falha). **Verifica:** `pytest tests/test_securefs_guardrail.py`. Cobre CA-12.
- [x] **T019** [P1] Join de qualidade (sem arquivos novos): suíte completa uma vez sobre o código integrado — `ruff check .`, `ruff format --check .`, `mypy src`, `pytest --cov=cve_agent` — com saída real em § Evidências; conferir cobertura `setup_wizard.py` ≥ 88% (não regride) e `securefs.py` ≥ 90%; checar `git diff --stat` contra § Arquivos Alterados (nenhum arquivo fora do plano; `[project].dependencies` intacta). Status → `em-verificacao`. Cobre CA-6.

### Rastreabilidade CA / SEC → T00x
| Requisito | Tasks |
|---|---|
| CA-1 | T005 |
| CA-2 | T001, T013 |
| CA-3 | T004, T015 |
| CA-4 | T002, T012 |
| CA-5 | T011 |
| CA-6 | T019 + Gates |
| CA-7 | T001–T004, T011–T017 (cada SEC abaixo) |
| CA-8 | T016 |
| CA-9 | T017 |
| CA-10 | atendido (ADR 001 rev. 2 Aceito) |
| CA-11 | T007 |
| CA-12 | T001–T004, T018 |
| CA-13 | T006, T008, T009, T010 |
| SEC-001 | T001, T013 |
| SEC-002 | T001, T013 |
| SEC-003 | T001 (teste documenta pai symlink aceito e `abspath`), T013 |
| SEC-004 | T012 |
| SEC-005 | T003, T015 |
| SEC-006 | T004, T015 |
| SEC-007 | T007 (flags/AST), T016 (conversão de exceções, sentinela) |
| SEC-008 | T002, T012, T013 |
| SEC-009 | T002 (e), T013 (e), T014 (a–d) |
| SEC-010 | T017 |
| SEC-011 | T004 (hook), T015 |
| SEC-012 | T011 |

### Fan-out de verificação previsto (após `em-verificacao`, mesma mensagem)
- 🧪 QA ∥ 🔒 Security (**obrigatório**: segredos + persistência) ∥ 👑 Review (contexto limpo) — QA CA a CA (CA-1..13) com evidência real; Review confere a allowlist do guardrail (T018), ausência de `lstat`+caminho, `mkstemp` e `read_text/write_text/chmod` por caminho nos módulos do home.
- Security re-audita **SEC-001..012** (testes sugeridos de `security-review.md`) e **confirma explicitamente o ponto do ambiente dos subprocessos** (SEC-010): `env` de `gh`/`git` sem chaves da allowlist exceto `GITHUB_TOKEN`, inclusive as carregadas do `.env` pelo callback global, e nenhum segredo em `os.environ`. Confirma também CA-13 (execução real do `pip-audit`), SEC-007 mitigado (não aceito) e ausência de Critical/High abertos.
- Join do TL: só `aprovada-para-entrega` com `qa-report.md` (evidência real), `security-review.md` e `review.md` APPROVED; Critical/High só por § Aceite de Risco com ciência do usuário (proibido para SEC-007).

### Gates
- [x] QA aprovado (`qa-report.md`)
- [x] Security liberado (`security-review.md` — re-auditoria SEC-001..012 + ambiente dos subprocessos + CA-13)
- [x] Review aprovado (`review.md`)
- [x] Entrega fechada + DoD validado pelo PO

## Riscos Aceitos
- nenhum (SEC-003 é Low, aceito por decisão técnica; SEC-007 High será **mitigado**, não aceito)

## Evidências
<!-- Developer/Ops: saída REAL de testes/lint/tipos/pip-audit/dependency-lock. -->
### Onda W1 (G1..G5) — join do Developer, 2026-12-04
Suíte completa uma vez sobre o código integrado (`.venv/bin/python -m pytest -q --cov=cve_agent`):
```
316 passed in 18.44s
TOTAL 3257 stmts, 250 miss, 92%   (securefs.py 90% · setup_wizard.py 91%)
```
`.venv/bin/ruff check .` → `All checks passed!` · `.venv/bin/mypy src` → `Success: no issues found in 49 source files`.
`ruff format --check .`: `tests/test_typer_ast.py` (G3) foi formatado no join → verde; resta `tests/test_gitignore.py`, **pré-existente** (task 004, inalterado desde a main), fora do escopo desta task.
Por grupo (saída real dos subagentes, conferida no disco pelo join):
- **G1 (T001–T004)** `pytest tests/test_securefs.py --cov=cve_agent.securefs` → `58 passed`, securefs 90%; mypy strict no módulo ok; red inicial = ImportError.
- **G2 (T005–T006)** `pytest tests/test_readme.py` → `3 passed`. *Ressalva:* red do TDD não comprovado.
- **G3 (T007)** red: `2 failed, 1 passed`; green: `12 passed` (test_typer_ast + test_cli + test_logging_and_cli).
- **G4 (T008–T010)** `pytest tests/test_audit_deps.py` → `15 passed` (reconferido no join); `bash -n` ok. dependency-lock: sha256 de `[project].dependencies` idêntico antes/depois (`286c84bc…d2d169b2d0fa`); único diff em `pyproject.toml` = `pip-audit>=2.7` no extra `dev`; sem lockfile no repo. **T010 real** (venv isolado no scratchpad, instalação com rede rc=0): `No known vulnerabilities found` / `audit-deps: OK` / `EXIT=0`. `.pip-audit-ignore` sem exceções.
- **G5 (T011)** relatório do subagente veio vazio ("placeholder"); o join **verificou diretamente**: `pytest tests/test_parse_repo_ref.py tests/test_setup_wizard.py` → `88 passed`, ruff ok. *Ressalva:* red do TDD não comprovado.

### Onda W2 (G6, T012–T017) — join do Developer, 2026-12-04
Suíte completa reexecutada pelo join sobre o código integrado (`.venv/bin/python -m pytest -q --cov=cve_agent`):
```
389 passed in 18.30s
securefs.py 342 stmts 32 miss 91% · setup_wizard.py 498 stmts 28 miss 94% · TOTAL 3402 stmts 246 miss 93%
```
`ruff check .` → `All checks passed!` · `mypy src` → `Success: no issues found in 49 source files` · `ruff format --check .`: só `tests/test_gitignore.py` (pré-existente, task 004).
`grep` em `setup_wizard.py`: restam apenas `read_text` nas linhas 362 (`package.json` do repo alvo) e 531 (`config.example.yaml`) → vão para a allowlist justificada do guardrail T018; nenhum `write_text`/`chmod`/`os.replace`/`mkstemp`.
Red/green por item (saída real do subagente; red de T016/T017 por **mutação**, não por teste escrito antes — registrado como ressalva):
- **T012** red `7 failed, 4 passed` → green `54 passed` · **T013** red `14 failed, 7 passed` → `21 passed` · **T014** red `15 failed, 4 passed` → `19 passed` · **T015** red `6 failed, 4 passed` → `10 passed` (lote T013–T015: red `26 failed, 14 passed` → `94 passed`).
- **T016** mutação (`str(exc)` + sem passthrough): `8 failed, 4 passed` → restaurado, `19 passed`. **T017** mutação (`os.environ` + `_proc_env` sem filtro): `6 failed, 1 passed` → restaurado, `19 passed`.

### Onda W3 (G7, T018) e join de qualidade final (T019) — 2026-12-04
Suíte completa final (`.venv/bin/python -m pytest -q --cov=cve_agent`) reexecutada pelo join:
```
410 passed in 19.56s
securefs.py 342 stmts 32 miss 91% · setup_wizard.py 498 stmts 28 miss 94% · TOTAL 3402 stmts 246 miss 93%
```
`ruff check .` → `All checks passed!` · `mypy src` → `Success: no issues found in 49 source files` · `ruff format --check .`: só `tests/test_gitignore.py` (pré-existente, task 004, fora do escopo).
`git diff --stat` (arquivos rastreados): 6 arquivos, +332/−102 (`setup_wizard.py` +406 linhas líquidas de mudança, README, `main.py`, `pyproject.toml`, `tests/test_setup_wizard.py`, `memories/architecture.md`); demais arquivos são novos (ver § Arquivos Alterados).
**T018 (G7):** `tests/test_securefs_guardrail.py` → `21 passed`. Red/green: cópia do pacote com `_violadora` injetada em `setup_wizard.py` → `1 failed` (`E/S por caminho proibida`: write_text, chmod, replace, mkstemp, open); sem a violação → `1 passed`; com `ALLOWLIST=set()` o módulo real falha (prova que as 2 leituras são as únicas violações); teste in-suite injeta 15 violações sintéticas e todas falham. Allowlist final (2, ambas fora do home): `detect_test_command` (`package.json` do repo alvo) e `_read_base` (`config.example.yaml`).

### Entrega (Ops) — 2026-12-04
`dependency-lock`: sha256 de `[project].dependencies` inalterado (G4). Build check: `410 passed`, `ruff check` ok, `mypy src` ok (49 arquivos), `import cve_agent` → `0.2.3`.
Versão `0.2.2 → 0.2.3` (patch: hardening/fix) em `pyproject.toml` e `src/cve_agent/__init__.py`; `CHANGELOG.md` atualizado. Mensagem validada por `.claude/hooks/dotagents-commit-check.sh` (exit 0). Commit `5f598a4` na branch `fix/005-hardening-setup-readme` (29 arquivos, sem `.env`/`config.yaml`/`state.db`/`approval.key`; único match de "secret" é sentinela de teste).

## Arquivos Alterados
| Arquivo | Mudança |
|---|---|
| `src/cve_agent/securefs.py` (novo) | E/S segura do home: fd/`O_NOFOLLOW`, `secure_read`, temporários, `commit_pair` com rollback (T001–T004) |
| `tests/test_securefs.py` (novo) | 58 testes de securefs |
| `README.md` | URL real do clone + seção "Auditoria de dependências" (T005–T006) |
| `tests/test_readme.py` (novo) | 3 testes |
| `src/cve_agent/main.py` | `Typer(pretty_exceptions_enable=False, pretty_exceptions_show_locals=False)` (T007) |
| `tests/test_typer_ast.py` (novo) | guardrail AST do Typer (CA-11) |
| `pyproject.toml` | extra `dev` + `pip-audit>=2.7` (T009) |
| `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, `.pip-audit-ignore` (novos) | wrapper fail-closed, parser de exceções, lista de exceções vazia (T008–T009) |
| `tests/test_audit_deps.py` (novo) | 15 testes offline |
| `src/cve_agent/setup_wizard.py` | W1: regex e `parse_repo_ref` (T011) · W2: `SetupError`⊂`SecureFsError`, loader alinhado, `_Dirs`, filhos do home e `origin`, commit transacional, conversão de exceções, overlay de segredos e `env` explícito (T012–T017) |
| `tests/test_parse_repo_ref.py` (novo) | casos de `.git`, `.git.git`, colisão `a-b/c` vs `a/b-c` |

| `tests/test_setup_loader.py`, `tests/test_setup_commit.py`, `tests/test_setup_errors.py` (novos) | 11 + 43 + 19 testes (G6) |
| `tests/test_setup_wizard.py` | só o `fake` de `test_clone_repo_uses_argv_and_reuses` (agora responde `remote get-url origin`, D8c) |
| `src/cve_agent/securefs.py` | **fora da lista do G6**, acréscimos aditivos: `InsecureModeError`, `secure_read(..., forbid_mode_bits)`, `open_child_dir` |

| `tests/test_securefs_guardrail.py` (novo) | guardrail AST D11/CA-12 (21 testes): `HOME_MODULES`, `KNOWN_DEBT`, `EXEMPT`, allowlist de 2 entradas |

## Decisões Técnicas e Consolidações Autônomas
- ADR 001 rev. 2 (`docs/adr/001-setup-home-seguro-e-gravacao-transacional.md`) é a fonte única das decisões D1–D13.
- Planejamento (TL): `parse_repo_ref` (T011) vive em `setup_wizard.py`, mas é isolado em G5/W1 para rodar em paralelo a `securefs`; todo o restante de `setup_wizard.py` é sequencial em G6. `commit_pair` recebe hook `before_commit` para que `Database` seja criado no prepare sem acoplar `securefs` ao wizard (sem ciclo de import).
- `pip-audit` altera o manifesto (extra `dev`): autorizado por esta task (D13) e **obrigatoriamente** executado pelo `dependency-lock` em T009. A referência no uso do `dependency-lock` é feita via README/script (as skills são agnósticas e não são editadas).
- **[W1] Desvio de D13 (T009/T010):** `pip-audit --strict` sobre o ambiente instalado falha com `cve-agent: distribution marked as editable` (e `--skip-editable` + `--strict` trata o item pulado como erro). O wrapper audita os **pins congelados do ambiente excluindo `cve-agent`** (`--strict --no-deps --disable-pip -r`), falhando fechado (exit 1 vulnerável · 2 exceções inválidas · 3 pip-audit ausente · 4 não auditou). Security/Review devem confirmar que atende CA-13.
- **[W1] `securefs` ↔ `SetupError`:** `securefs` não importa `setup_wizard`; levanta `SecureFsError` (mensagem fixa). A G6 (T013+) precisa fazer `SetupError` herdar de `SecureFsError` ou convertê-lo.
- **[W1] Checagem fail-closed usa `os.rename`** (e não `os.replace`) em `os.supports_dir_fd`, pois `os.replace` não consta nessa lista no Linux, embora aceite `dir_fd`.
- **[W1] Lacunas conhecidas para o QA:** caminhos de falha de rede/CVE do wrapper (exit 1 e 4) sem teste automatizado (exigem rede); exit 2 só coberto no parser; cobertura do `securefs` em 90% (no limite; ramos defensivos de `OSError`).
- **[W2] Desvio de arquivos:** o G6 alterou `securefs.py` (fora da lista permitida) por necessidade do ADR: `forbid_mode_bits` evita o TOCTOU de `fstatat`+`open` ao recusar `.env` fora de 0600; `open_child_dir` abre `repos/` relativo ao fd do home (D8a). Cobertos em `tests/test_setup_commit.py`. O Review/Security devem conferir.
- **[W2] Interpretações do D8:** `dest` existente como diretório real **sem** `.git` segue para clonar; `dest/.git` não-diretório é `SetupError`. Colisão `a-b/c` vs `a/b-c` resolvida comparando o `origin` (mismatch/ilegível → `SetupError`).
- **[W2] Home criado cedo** (logo após o check do `git`, antes dos prompts) para falhar cedo em symlink (CA-2); recusa posterior deixa home vazio 0700 sem `.env`/`config.yaml`. Falha no commit após o prepare deixa `state.db` recém-criado (inofensivo; `.env`/`config.yaml` intactos, coberto por teste).
- **[W2] Mensagem de rollback** quando o `os.replace` do config falha vem do `securefs` ("falha ao gravar o .env; nada foi alterado"), fixa e sem segredo.


- **[W3] Escopo real do guardrail D11:** `HOME_MODULES = ("setup_wizard.py",)` (único módulo que importa `securefs` hoje). `KNOWN_DEBT` (não enforced): `config.py`, `main.py`, `runtime.py`, `database.py`, `approvals/tokens.py`; teste varre `src/` e falha se módulo novo tocar o home sem estar classificado.
- **[W3] 🚨 Achado fora do escopo (verificado pelo join):** `src/cve_agent/approvals/tokens.py:14-26` (`load_or_create_secret(home)`, chamado por `runtime.py:76`) lê/cria o segredo HMAC `approval.key` no home **por caminho** (`path.exists/stat/read_text`, `home.mkdir/chmod`, `os.open(path)`) — mesma classe de SEC-001/002/003 (symlink/TOCTOU). Não entrou no plano nem em `memories/architecture.md § dívida` (que lista `config.load_raw`, `Database/state.db`, `init`). **Decisão pendente do usuário** (migrar nesta task / nova task / aceitar como dívida registrada).


- **[Join TL] Fan-out de verificação (2026-12-04):** QA ✅ APROVADO (It. 1/3) · Review ✅ APPROVED (It. 1/3) · Security ✅ LIBERADO (It. 2/3, re-auditoria SEC-001..012 todos ✅; 0 Critical, 0 High). Artefatos: `qa-report.md`, `review.md`, `security-review.md` (conferidos pelo join; vereditos escritos nos próprios arquivos).
- **[Join TL] Achados aceitos como Low/Info, sem bloqueio** (nenhum Critical/High aceito → § Riscos Aceitos permanece vazio): QA D1 (Sev4: `state.db` vazio permanece após falha de commit; inofensivo) · Review F1..F7 · Security SEC-014 (`.env` e quebras de linha Unicode no valor), SEC-015 (`CVE_AGENT_HOME=""`), SEC-016 (mensagem do rollback divergente não cita o backup), SEC-017 (`audit-deps.sh` não hermético: cache/PATH/grep).
- **[Join TL] SEC-013 (Medium, pré-existente):** `approvals/tokens.py` (`approval.key` por caminho) → **task 008** (decisão do usuário). A dívida passa a constar em `memories/architecture.md`. `sandbox.py:77-85` (`shutil.copyfile` de credenciais, segue symlink; Info) fica anotado como insumo da 008.
- **[Join TL] Correção documental pendente:** `README.md:137` diz que audita "o ambiente instalado", mas o wrapper audita os pins sem o projeto (Review F2); ADR 001 precisa de nota sobre o desvio de D13 (Security). Aguardam decisão do usuário (ver resumo ao usuário).


## Pendências (backlog)

### Ação do usuário (fora da squad — não é item de código)
- [ ] **U1 — Rotacionar o webhook do Google Chat.** A URL (com key/token) foi colada no chat da sessão original; nunca foi para o repositório (auditado), mas está exposta na conversa. Criar um novo webhook e atualizar `GOOGLE_CHAT_WEBHOOK_URL` em `~/.cve-agent/.env`.

### Documentação
- [x] **P1 — README: trocar o placeholder `<url-do-repositorio>`** por `https://github.com/rcelebrone/Security-Agent-Developer.git` e a pasta `cve-agent` por `Security-Agent-Developer` (no bloco `git clone ... && cd ...`). Rota docs.

### Hardening do setup (dívida P3, origem task 002 — ver `memories/architecture.md`)
- [x] **P2 — SEC-003:** symlink em `~/.cve-agent` e gravação não transacional de `.env` + `config.yaml` (se um falha, o outro fica inconsistente). Toca § Superfícies Sensíveis (segredos) → exige Security.
- [x] **P3 — `.env` não-UTF8** é ignorado sem aviso; sugestão: `encoding="utf-8"` na leitura + aviso em stderr (sem conteúdo).
- [x] **P4 — RV-8:** `org/repo.git.git` vira `repo.git` em `parse_repo_ref` (nome derivado). Ver `docs/done/002-setup-wizard/review.md`.

### Qualidade / processo
- [ ] **P5 (→ task 006, pendente) — Smoke automatizado do `install.sh`:** hoje não há teste; o defeito do `python3-venv` ausente só apareceu em clone limpo (task 003). Avaliar um script de smoke (clone limpo + `CVE_AGENT_HOME` temporário + `./install.sh --yes --repo <path> --ai claude --notify none`) rodável localmente/CI.
- [ ] **P6 (→ task 007, pendente) — Redespachar os gates da task 004 em contexto limpo:** QA/Security/Review foram escritos pelo TL na mesma sessão (violação registrada em `docs/done/004-gitignore-local-config/task.md § Log`). Opcional: re-verificar com subagentes e anexar o resultado.
- [ ] **P7 (→ task 007, pendente) — Oportunidades registradas e ainda não decididas:** OM-QA-1..3 (`docs/done/002-setup-wizard/qa-report.md`) e OM-REV-1..2 (`docs/done/002-setup-wizard/review.md`).

## Contexto para quem retomar
- Repo: `origin` = https://github.com/rcelebrone/Security-Agent-Developer.git; branch `main` publicada; branches locais `feat/001`, `feat/002`, `docs/003`, `fix/004` já estão contidas na `main` (não foram enviadas).
- Sem identidade git configurada na máquina: commits usam `-c user.name/user.email` copiados do último commit (sem alterar config).
- Não existe § Deploy em `memories/architecture.md`: deploy remoto não existe; `push` só quando o usuário pedir.
- Config real do usuário vive em `~/.cve-agent/` (fora do repo; coberta pelo `.gitignore` desde a 0.2.2).

## Log
- 2026-12-04 — 📋 PO: (intake) → 🔍 em-refinamento — pendências registradas a pedido do usuário para retomada após reset de contexto; Gate de Completude ainda não escrito.
- 2026-12-04 — 📋 PO: 🔍 em-refinamento → 🔍 em-refinamento — decomposta em 005/006/007 por decisão do usuário; Gate de Completude escrito; aguarda confirmação da política de symlink (segurança) antes de `spec-aprovada`. Tasks 006 e 007 criadas (em-refinamento).
- 2026-12-04 — 📋 PO: 🔍 em-refinamento → 📐 spec-aprovada — usuário confirmou política de symlink (recusar e abortar); sem lacunas bloqueantes. Próximo: 🏛️ Architect (toca § Superfícies Sensíveis: segredos → acionar 🔒 Security).
- 2026-12-04 — Architect: 📐 spec-aprovada → 📐 spec-aprovada — avaliação concluída: Notas do Architect escritas, ADR 001 criado (Proposta); toca segredos/persistência → threat modeling do 🔒 Security antes do planejamento do TL. Status inalterado (somente TL/PO).
- 2026-12-04 — 📋 PO: Gate refinado (P4/CA-5) — usuário decidiu recusar `repo.git.git` com erro (alinhado à proposta do Architect). Security liberado para threat modeling.
- 2026-12-04 — 📋 PO: Gate/DoD ampliados (CA-7..CA-10) — usuário decidiu SEC-002/003/004/009c (recomendado) e mitigar todas as ameaças SEC-001..012. Próximo: 🏛️ Architect revisa ADR 001 (rev. 2); TL só planeja após ADR aceito.
- 2026-12-04 — 📋 PO: escopo ampliado (CA-11..13) — usuário aprovou OM-SEC-1..3 (teste AST Typer, módulo securefs, pip-audit). Architect informado para refletir `securefs` na rev. 2 do ADR.
- 2026-12-04 — Architect: ADR 001 rev. 2 → Aceito — cobre SEC-001..012 (D1–D10) e OM-SEC-1..3 (D11–D13: `securefs`+guardrail AST, teste AST do Typer, `pip-audit` como extra dev); Notas do Architect substituídas por referência à rev. 2; dívida de runtime registrada em memories/architecture.md. Status inalterado (somente PO/TL).
- 2026-12-04 — Tech Lead: spec-aprovada → planejada — validado Gate escrito + ADR 001 rev. 2 Aceito (CA-10; fast-track não aplicável: toca segredos/persistência, Notas do Architect presentes); checklist T001–T019 em 7 grupos/3 ondas (W1: G1∥G2∥G3∥G4∥G5 · W2: G6 · W3: G7) com rastreabilidade CA/SEC → T00x; fan-out QA∥Security∥Review previsto. Sem push/deploy remoto.
- 2026-12-04 — Developer: planejada → em-implementacao — branch fix/005-hardening-setup-readme criada a partir da main (checkpoint: tag checkpoint/005-pre-w1); onda W1 (G1..G5) despachada em paralelo.
- 2026-12-04 — Developer: em-implementacao → em-implementacao — join da onda W1 (G1..G5; T001–T011 [x]); suíte completa 316 passed, cobertura 92%, ruff/mypy verdes. G5 reportou vazio e foi verificado diretamente no disco. Onda W2 (G6, T012–T017) liberada.
- 2026-12-04 — Developer: em-implementacao → em-implementacao — join da onda W2 (G6; T012–T017 [x]); suíte completa reexecutada: 389 passed, cobertura 93%, ruff/mypy verdes; relatório do G6 conferido no disco. Onda W3 (G7: T018 guardrail, T019 join de qualidade) pendente.
- 2026-12-04 — Developer: em-implementacao → em-verificacao — W3 concluída (T018 [x]) e join de qualidade T019 [x]: 410 passed, cobertura 93%, ruff/mypy verdes. Achado fora do escopo registrado (approvals/tokens.py). Fan-out de verificação (QA ∥ Security ∥ Review) pendente de despacho.
- 2026-12-04 — Tech Lead: em-verificacao → aprovada-para-entrega — join: qa-report (APROVADO, evidência real), security-review (LIBERADO, sem Critical/High), review (APPROVED); Gates QA/Security/Review marcados. Task 008 aberta para SEC-013. Pendente: [S/N] do Ops e decisões do usuário sobre achados Low/OMs.
- 2026-12-04 — Ops: aprovada-para-entrega → ciclo local fechado — [S] do usuário; 0.2.3, commit 5f598a4; sem deploy remoto (não há § Deploy).
- 2026-12-04 — PO: aprovada-para-entrega → entregue — DoD CA-1..CA-13 validado (QA/Review/Security); achados Low e OMs seguem para a onda 2 (task 009) por decisão do usuário; SEC-013 → task 008 (incluída na onda 2). Resumo ao usuário: sem premissas assumidas; nenhum risco aceito.
- 2026-12-04 — Tech Lead: entregue → arquivada — compound: nó `home-secure-io` criado, `setup-wizard-secrets` e dívida atualizados; guardrails (AST do Typer e do home, `audit-deps.sh`) verdes; task movida para docs/done/. U1 (rotacionar webhook) segue como ação do usuário.
