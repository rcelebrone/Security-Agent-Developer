# Task 008 — Melhorias pós-verificação da 005 (inclui hardening do `approval.key`)

**Tipo:** refactor <!-- hardening de segurança + guardrails + qualidade; sem mudança funcional além das correções listadas -->
**Status:** 📦 entregue
**Prioridade:** P2 · **Branch:** fix/008-melhorias-pos-verificacao-005 · **Criada:** 2026-12-04
**Retomar em:** —
**Retro:** n/a

## Demanda
Usuário (2026-12-04, antes de dormir): "segue outra onda com as melhorias, quando terminar, fecha novamente o ciclo e faz outro push pra main … faça de forma autônoma."
Escopo = achados e oportunidades dos gates da task 005 (`docs/done/005-pendencias-pos-publicacao/{qa-report,review,security-review}.md`) + a antiga task 008 (`approval.key`, SEC-013). Fora: tasks 006 e 007 (backlog anterior), U1 (ação do usuário).

## Mandato de autonomia (registro)
O usuário está ausente. Decisões de segurança abaixo seguem **a política que ele já confirmou** (recusar symlink e abortar; "recomendado" nas 4 decisões do Security) e as **opções recomendadas pelos revisores**. Cada uma está como `[A#]` e **será sinalizada no resumo final** para revisão do usuário. Nada irreversível: push só à `main`, sem deploy remoto, sem force.

## Itens (origem → entrega)
| ID | Origem | Entrega |
|---|---|---|
| I1 | SEC-013 (Medium) / OM-SEC-5 / OM-REV-1 | `approvals/tokens.py` (`approval.key`) migra para `securefs`; também `config.load_raw`, `Database`/`state.db` e `init` — esvaziar `KNOWN_DEBT` e ampliar `HOME_MODULES` do guardrail. Se algum módulo não puder migrar sem risco, permanece em `KNOWN_DEBT` com motivo. |
| I2 | SEC-014 / OM-SEC-4 | `.env`: valor rejeitado se contiver qualquer separador de linha Unicode (`\x0b \x0c \x1c \x1d \x1e \x85    ` etc.); teste de ida e volta (escrever→reler) parametrizado. |
| I3 | SEC-015 | `CVE_AGENT_HOME=""` tratado como não definido (home padrão), nunca o diretório corrente. |
| I4 | SEC-016 | Estado "possivelmente divergente": mensagem fixa cita o **nome** do backup (sem conteúdo) e o backup não é removido pela limpeza de órfãos. |
| I5 | SEC-017 / OM-SEC-6 / OM-REV-2 / F5 | `scripts/audit-deps.sh` hermético: usa `$PYTHON -m pip_audit` e a saída JSON (sem `grep` de texto); dígitos ASCII no regex; cache não mascara falta de rede; teste com `pip-audit` falso cobrindo exit 1/2/3/4. |
| I6 | Security Info | `sandbox.py` (cópia de `~/.claude/.credentials.json` com `shutil.copyfile`, segue symlink): copiar sem seguir symlink e só arquivo regular do próprio usuário. |
| I7 | QA D1 / OM-QA-3 | Após falha de commit, o `state.db` criado só por esta execução é removido (listdir do home volta ao estado anterior); teste. |
| I8 | Review F1 | `KeyboardInterrupt`/`BaseException` logo após o 1º `replace` faz rollback do `.env` (fechar a janela residual) ou, se inviável, registrar no ADR com justificativa. |
| I9 | Review F2 + Security nota | README: auditoria usa os pins do ambiente (não "ambiente instalado"); ADR 001 recebe nota do desvio de D13. |
| I10 | Review F3, F6 | Remover `assert` morto (`setup_wizard.py`); teste de traceback com nome fiel (usar `format_exception` real). |
| I11 | Review F4 / OM-REV-3 | Detector do guardrail cobre atributos de `Path(...)` (`replace/rename/open/mkdir/unlink/touch/write_*`) e a allowlist é por (função, tipo, **linha de contexto/trecho**). |
| I12 | OM-REV-4 / F7 | `CVE_AGENT_DEBUG=1` mostra só classe + traceback **sem locals** e sem valores; padrão continua mensagem fixa; teste com sentinela. |
| I13 | OM-REV-5 | `write_env_file` (sem uso em produção): **decisão [A3]** manter como fino wrapper documentado (API pública estável), com teste; sem remoção. |
| I14 | OM-REV-6 / OM-QA-1 | `ruff format` aplicado a `tests/test_gitignore.py`; `scripts/check.sh` (ruff check + `ruff format --check` + mypy + pytest) como gate único documentado no README. |
| I15 | OM-QA-2 | Teste e2e com subprocess real (CLI) para falha da 2ª gravação e "nenhum segredo em stdout/stderr/environ". |
| I16 | OM-QA-4 | Mutation testing leve restrito a `securefs.py`: `scripts/mutation-securefs.py` com mutantes (os 8 do QA + novos), roda offline, fora do pytest; relatório de mortos/sobreviventes registrado. |

## Gate de Completude (PO)
| # | Pergunta | Resposta |
|---|---|---|
| 1 | Escopo | Dentro: I1–I16 acima. Fora: tasks 006/007; U1; qualquer mudança de comportamento funcional não listada; deploy remoto. |
| 2 | Comportamento esperado | I1: `approval.key` — symlink/dangling/FIFO/não-regular/dono alheio/bits de grupo-outros/chave vazia ou curta (<32 bytes) → **erro fatal com mensagem fixa** `[A1]`; criação com `O_EXCL`, 0600, via fd do home. I2: rejeitar separadores Unicode com `SetupError` de mensagem fixa `[A2]`. I3: vazio = padrão. I4–I16 conforme a tabela. |
| 3 | Edge cases / resolvido | symlink em cada filho do home; FIFO sem travar; chave com tamanho inválido; race entre criação e leitura da chave; `.env` com `\x85`/` `; `CVE_AGENT_HOME=""`/espaços; falha forçada em cada fase do commit; `pip-audit` ausente/cache/timeout. Resolvido = CA-1..CA-16 verdes, suíte completa verde, Security LIBERADO sem Critical/High. |
| 4 | Dependências externas | Nenhuma nova em runtime. `pip-audit` já é extra `dev`. Rede só para execução real do `audit-deps.sh` (evidência). |
| 5 | Regras de negócio | `memories/architecture.md` (Modelo de Ameaças, Dívida) e nós `home-secure-io`/`setup-wizard-secrets`; tokens HMAC de aprovação são uso único com decisão atômica no SQLite (task 001). |

**Premissas assumidas (segurança → decididas sob o mandato de autonomia, sinalizar ao usuário):**
- **[A1]** `approval.key` inválido é **fatal** (não "ignorar com aviso"): sem chave não há aprovação segura; difere do `.env` (que é ignorado com aviso) por ser a raiz de confiança dos links HMAC. Alinhado à política "recusar e abortar".
- **[A2]** Separadores de linha Unicode no valor do `.env` são **recusados** (não normalizados): normalizar mudaria o segredo silenciosamente.
- **[A3]** `write_env_file` é mantido (não removido): remoção não é pedida e quebraria API pública.
- **[A4]** Compatibilidade: chave existente válida (32 bytes hex, 0600, dono) continua aceita sem migração.
- **[A11]** (Security, fora da política explícita) `fchmod 0700` do home em runtime (A10): aceito **com limites** — só no home exato, com aviso, nunca em cwd/`$HOME`/`/tmp`.
- **[A12]** Home de outro uid (ex.: volume de container) passa a ser **fatal** até para ler a chave existente (fail-closed).
- **[A13]** Recusa de separadores no `.env` derivada de `splitlines` em runtime, incluindo C0/C1, U+2028/9 e substitutos isolados; valores antigos mesclados também validados (extensão conservadora de A2; SEC-024/025).
- **[A14]** Teto de **180 dias** para exceções do `.pip-audit-ignore` (regra nova, conservadora).
- **[A15]** Sandbox: limites de tamanho por arquivo (`.credentials.json` ≤ 1 MiB, `.claude.json` ≤ 16 MiB) e `O_NONBLOCK`; arquivo pulado gera aviso nomeando-o.
- **[A16]** `config.yaml` symlinkado é **recusado** em `init --force` e `load_raw` (muda o comportamento de quem usa dotfiles; consistente com a política confirmada de recusar symlink).
- Emendas **E1–E9** do Security (`security-review.md`) e requisitos **SEC-018..039** passam a ser critérios de aceite (CA-17 estendido: Security LIBERADO com SEC-018..039 ✅).

## NFRs
- Sem PII; sem dependência nova em runtime; sem regressão de cobertura (baseline 93%; `securefs` ≥ 90%); `ruff format --check .` verde no repo inteiro ao final.

## DoD (Critérios de Aceite)
- [x] **CA-1** (I1): `approval.key` só é lido/criado por `securefs`; os casos do Gate 3 (symlink, dangling, FIFO, dono alheio, bits frouxos, vazia/curta) falham com mensagem fixa sem vazar conteúdo; chave válida existente continua aceita.
- [x] **CA-2** (I1): `KNOWN_DEBT` do guardrail reduzido; todo módulo migrado está em `HOME_MODULES`; o restante tem motivo registrado.
- [x] **CA-3** (I2): teste de ida e volta do `.env` com todos os separadores Unicode; valor com separador é recusado.
- [x] **CA-4** (I3): `CVE_AGENT_HOME=""` usa o home padrão (teste).
- [x] **CA-5** (I4): mensagem de estado divergente cita o nome do backup; limpeza de órfãos não o remove (teste).
- [x] **CA-6** (I5): `audit-deps.sh` usa JSON e `$PYTHON -m pip_audit`; teste com `pip-audit` falso cobre exit 0/1/2/3/4; README descreve o comportamento real.
- [x] **CA-7** (I6): cópia de credenciais no sandbox não segue symlink (teste).
- [x] **CA-8** (I7): após falha de commit, `listdir(home)` volta ao estado anterior (teste).
- [x] **CA-9** (I8): `KeyboardInterrupt` após o 1º `replace` não deixa `.env` novo com `config.yaml` antigo (teste) — ou ADR registra a limitação com justificativa.
- [x] **CA-10** (I9): README e ADR 001 (nota D13 + decisões novas) atualizados.
- [x] **CA-11** (I10): `assert` morto removido; teste de traceback usa `format_exception` real.
- [x] **CA-12** (I11): detector do guardrail cobre `Path(...)` e allowlist mais estrita; testes sintéticos para cada violação.
- [x] **CA-13** (I12): `CVE_AGENT_DEBUG=1` mostra classe+traceback sem locals/valores; padrão inalterado (teste com sentinela).
- [x] **CA-14** (I13/I14): `write_env_file` documentado e testado; `ruff format --check .` verde no repo inteiro; `scripts/check.sh` existe, roda os 4 gates e está no README.
- [x] **CA-15** (I15): teste e2e subprocess: falha da 2ª gravação e ausência de segredo em stdout/stderr/environ.
- [x] **CA-16** (I16): `scripts/mutation-securefs.py` roda offline; todos os mutantes mortos ou sobreviventes justificados; resultado colado em Evidências.
- [x] **CA-17**: suíte completa, `ruff check`, `ruff format --check`, `mypy` verdes; cobertura total ≥ 93%; Security LIBERADO (0 Critical/0 High).

## Notas do Architect
**Gate validado:** `## Gate de Completude` presente, 5 respostas escritas, premissas [A1..A4] com justificativa. **Fast-track: não** (toca § Superfícies Sensíveis: segredos/chaves, persistência, entrada→saída `.env`, integração de credenciais). 🔒 Security entra com threat modeling antes da implementação. **Sem bloqueio:** nenhuma decisão fora do mandato; decisões novas do Architect estão em [A5..A10] (revisáveis, nada irreversível). Decisões formais: **ADR 001 rev. 3** (D13 nota + D14–D20); não criei ADR 002 porque `approval.key`, `Database` e `config` são a *adoção* de D11 (cuja "dívida" a rev. 2 listou explicitamente), não um componente novo — um único ADR mantém a rastreabilidade SEC→decisão num lugar só.

### Impacto estrutural
- Sem nova dependência de runtime. Um módulo novo pequeno: `src/cve_agent/diagnostics.py` (I12; stdlib; traceback sem mensagem/locals). `securefs.py` cresce (API da chave, arquivo de estado, cópia sem seguir link, backup de rollback, remoção "criada por mim"); continua só stdlib e sem importar de outros módulos do pacote.
- **Migram para `securefs`** (todos os 5 de `KNOWN_DEBT`): `approvals/tokens.py`, `config.py` (`load_raw` + `home_dir`), `database.py`, `main.py` (`init`, `add-repo`), `runtime.py` (só chama a chave; sem E/S própria → vai para `HOME_MODULES`). Entra também `sandbox.py` (I6). **`KNOWN_DEBT` fica vazia** (teste exige `== ()`); resíduo do SQLite fica registrado no ADR (D16) e em `memories/architecture.md § Dívida`, não como módulo isento.
- **Risco de migrar `Database` (avaliado):** o `sqlite3` abre o arquivo **por caminho** e deriva `-wal/-shm/-journal` do nome; não há API de fd (`/dev/fd/N` quebra os satélites; `SQLITE_OPEN_NOFOLLOW` não é exposto pelo módulo `sqlite3`; `chdir` é global e inseguro com asyncio/threads). Portanto **não** se promete E/S por fd para o SQLite. Alternativa adotada (D16): (1) `open_home(parent, create, fix_mode)` por fd; (2) `check_state_files` (`fstatat` sem seguir link; regular + dono) no arquivo e satélites; (3) **pré-criar** o `state.db` por fd (`O_CREAT|O_NOFOLLOW`, `fchmod 0600`) — elimina a janela de umask e o "create por caminho"; (4) `sqlite3.connect(path)`; (5) logo após o connect, reconferir `(st_dev, st_ino)` do nome contra o fd de (3) (troca detectada antes de qualquer escrita/migração); (6) fechar fds. Resíduo explícito: troca entre (5) e o uso posterior dos satélites e atacante de mesmo uid — fora de escopo (home 0700). Custos: `ApprovalServer`/`ApprovalService` abrem `Database` por requisição (~8 syscalls a mais, desprezível); comportamento muda para quem tem `state.db` symlinkado (agora recusado — política já confirmada).

### Desenho por item
| Item | Desenho | Módulos |
|---|---|---|
| **I1** `approval.key` | Novo `securefs.load_or_create_key(dfd, name, min_bytes=32)`: leitura via `secure_read(require_owner=True, forbid_mode_bits=0o077, max_bytes=4096)`; hex estrito (sem `bytes.fromhex` com mensagem do erro; mensagem fixa), `len ≥ 32` bytes; aceita `\n` final (A4: chave antiga de 64 hex, 0600, continua válida). Qualquer falha → `KeyFileError(SecureFsError)` **fatal, mensagem fixa** (caminho sanitizado, sem conteúdo; inclui dica "remova o arquivo para gerar nova chave — invalida links pendentes") [A1]. **Criação sem corrida:** `create_tmp(dfd, hex)` (0600, `O_EXCL`, fsync) + `os.link(tmp → approval.key)` (publica de forma atômica e exclusiva; leitor nunca vê arquivo vazio/parcial); `EEXIST` → descarta o tmp e relê (vence o concorrente); `link` não suportado (EPERM/ENOTSUP/EXDEV) → **fatal fail-closed** [A6]. Home aberto com `open_home(create=True, fix_mode=True)` (aviso em stderr se corrigir bits) [A10]. `tokens.load_or_create_secret(home: Path)` mantém a assinatura (compat. com `runtime.py`). `main.py` captura `SecureFsError` em volta de `build_runtime` e vira `_fail(str(exc))` (sem traceback); conferir que `build_runtime` fecha `http` no caminho de erro. | `securefs.py`, `approvals/tokens.py`, `runtime.py`, `main.py` |
| **I1** `config.load_raw` | `open_dir_plain(parent)` + `secure_read(max_bytes=1 MiB, require_owner=False)`; `SecureFsError → ConfigError` (mensagem fixa, caminho sanitizado); ausente → mesma mensagem atual. `YAMLError` segue como hoje. | `config.py` |
| **I1** `Database` | Ver "Risco de migrar `Database`". `check_state_files` **sobe** de `setup_wizard._check_state_files` para `securefs` (o wizard passa a chamá-lo). `:memory:` não muda. Remover `Path.parent.mkdir/chmod` e `Path(path).chmod`. | `database.py`, `securefs.py` |
| **I1** `init`/`add-repo` | `init`: `open_dir_plain(config.parent, create=True)` (+ `open_home` se estiver no home); existência por `fstatat_nofollow`; escrita por `write_atomic` (0600; antes umask — config só guarda `${VAR}`) [A9]; `_EXAMPLE.read_text()` é leitura do pacote → allowlist com trecho. `add-repo`: `write_atomic` no lugar de `cfg_path.write_text`. | `main.py` |
| **I2** | `_BAD_VALUE` passa a rejeitar `\x00`, `'` **e todo caractere em que `("a"+c+"b").splitlines()` divide** (`\n \r \x0b \x0c \x1c \x1d \x1e \x85    `) [A2]. Defesa em profundidade: `_render_env` é seguido de checagem `_parse_env(render) == merged` (divergência → `SetupError` fixo). Teste de propriedade: varre `0..sys.maxunicode`, deriva o conjunto de `splitlines` e exige recusa; ida e volta parametrizado. Parser **não** muda (`splitlines` continua mais conservador). | `setup_wizard.py` |
| **I3** | `securefs.home_path()` usa `os.environ.get("CVE_AGENT_HOME","").strip() or default`; `config.home_dir()` **delega** a `securefs.home_path()` (fonte única; hoje há duas leituras da variável e `Path("")` = `.`). | `securefs.py`, `config.py` |
| **I4** | Backup de rollback ganha prefixo próprio `BAK_PREFIX=".cve-agent-rollback-"` (≠ `TMP_PREFIX`) → `remove_orphans` **não** o remove (só o `finally` do commit bem-sucedido o remove). Mensagem de divergência cita o **nome** do backup (hex aleatório, sem conteúdo). No início de `commit_pair`, se existir `BAK_PREFIX*` de execução anterior: aviso fixo com o nome ("backup de rollback anterior preservado; remova após conferir"). Retenção de segredos antigos em 0600 até o usuário remover — decisão consciente [A8]. | `securefs.py` |
| **I5** | `audit-deps.sh`: `PY="${PYTHON:-python3}"`; checa `"$PY" -m pip_audit --version` (senão exit 3); roda `"$PY" -m pip_audit --strict --no-deps --disable-pip -r req --format json -o report.json --cache-dir <tmp descartável>` (cache novo ⇒ falta de rede aparece como falha, não é mascarada). Classificação **por JSON** num helper testável `scripts/audit_report.py` (`dependencies[].vulns` não vazio → exit 1; JSON ausente/inválido/`skip_reason`/rc≠0 sem vulns → exit 4; rc 0 + JSON válido → 0). `audit_ignore.py`: regex com `[0-9]` + `re.ASCII` (sem dígitos Unicode). Teste offline com Python falso (`PYTHON=<shim>`: `-m pip_audit` emula; resto delega ao real) cobrindo 0/1/2/3/4. | `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, `scripts/audit_report.py` (novo), `tests/test_audit_deps.py` |
| **I6** | `securefs.copy_regular_file(src, dst_dfd, dst_name, max_bytes=1 MiB)`: abre o **arquivo** com `O_NOFOLLOW` (pai é seguido: `~/.claude` symlinkado por dotfiles é comum e o ADR só valida o componente final), `fstat` no mesmo fd (`S_ISREG`, dono = uid), lê limitado, grava com `O_CREAT|O_EXCL|O_NOFOLLOW` 0600 + `fchmod`. `cli_profile`: falha/recusa → **pula a cópia e emite `log.warning` fixo** (não aborta o ciclo) [A5]; remover `os.chmod(d)` e `shutil.copyfile`. `sandbox.py` entra em `HOME_MODULES`. | `securefs.py`, `sandbox.py` |
| **I7** | `prepare_db` registra se `state.db` não existia e `(st_dev, st_ino)` após criar; em qualquer falha **após** o `before_commit` (commit_pair ou `write_atomic` do ramo sem segredos) remove `state.db` e satélites **só se o inode for o mesmo** (`securefs.remove_if_same(dfd, name, ident)`). Nunca remove DB pré-existente. | `securefs.py`, `setup_wizard.py` |
| **I8** | `commit_pair`: o `try/except BaseException` passa a envolver **os dois** `replace` e a fase é **inferida do sistema de arquivos**, não de flag (o `replace` consome o temporário): `tmp_env` ausente + `tmp_cfg` presente ⇒ `.env` novo/config antigo ⇒ rollback; `tmp_cfg` ausente ⇒ consistente (só re-propaga a interrupção). Fecha a janela entre o retorno do 1º `replace` e a atribuição. 2ª interrupção durante o rollback ⇒ caminho "divergente" (I4). Sem `pthread_sigmask` (portabilidade/complexidade). Teste: `os.replace` que delega e em seguida levanta `KeyboardInterrupt` no 1º replace. | `securefs.py` |
| **I9** | README (pins do ambiente, sem "ambiente instalado") + ADR 001 nota D13 — **ADR já feito pelo Architect (rev. 3)**; falta só o README. | `README.md` |
| **I10** | Remover `assert ref.path is not None` (substituir por checagem real ou `typing.cast`/estreitamento); teste de traceback usa `traceback.format_exception` real. | `setup_wizard.py`, `tests/test_setup_errors.py` |
| **I11** | Detector com **evidência de receptor**: `read_text/write_text/read_bytes/write_bytes/chmod/touch/unlink/mkdir/rmdir/symlink_to/hardlink_to` seguem proibidos em qualquer receptor (nomes inequívocos); `open/replace/rename` só quando o receptor é `Path(...)`, `a / b`, nome atribuído de expressão-Path (`Path(...)`, `home_dir()`, `.parent`, `.resolve()`, `.expanduser()`) ou parâmetro anotado `Path`/`PathLike` (taint intra-função; falsos negativos documentados, falsos positivos em `str.replace` evitados — o teste "código limpo" continua). `os.*` proibido por caminho: `open replace rename unlink remove mkdir makedirs rmdir link symlink chmod chown truncate utime`. Allowlist vira `(módulo, função, tipo, trecho-da-linha, motivo)`; o detector devolve `(linha, função, tipo, trecho)`; trecho divergente = violação; entrada obsoleta falha; teto 4 entradas. Casos sintéticos para cada violação e atualização de `test_detector_informa_linha_e_funcao`. | `tests/test_securefs_guardrail.py` |
| **I12** | `diagnostics.safe_trace(exc) -> str`: `traceback.extract_tb` ⇒ `Classe` + linhas `arquivo:linha em função` (**sem** mensagem da exceção, sem `.line`, sem locals, sem encadeamento). Só ativa com `CVE_AGENT_DEBUG == "1"` (exato); `run_wizard` monta a string **dentro** do `except` e imprime/anexa **fora** (sem `__context__`). Padrão inalterado. Teste com sentinela na mensagem, em `args` e em local. | `diagnostics.py` (novo), `setup_wizard.py` |
| **I13** | `write_env_file` fica (wrapper do mesmo mecanismo; docstring "API pública estável; sem uso em produção") + teste de caracterização [A3]. | `setup_wizard.py`, `tests/test_setup_wizard.py` |
| **I14** | `scripts/check.sh` (`set -euo pipefail`; `"${PYTHON:-python3}" -m ruff check .`, `ruff format --check .`, `mypy src`, `pytest`), documentado no README; `ruff format` em `tests/test_gitignore.py` e no que `--check .` apontar. Formatação do repo inteiro **por último** (evita churn entre grupos). | `scripts/check.sh` (novo), `README.md`, formatação |
| **I15** | Teste e2e com subprocess real do CLI (`python -m cve_agent …` com `CVE_AGENT_HOME` temporário e `git` simulado no `PATH`): um `sitecustomize.py` de teste (num diretório em `PYTHONPATH`) faz o 2º `os.replace` falhar e grava no `atexit` as **chaves/valores de `os.environ`** em arquivo; o teste exige sentinela ausente de stdout/stderr/dump do environ e `.env`/`listdir(home)` restaurados. | `tests/test_setup_e2e.py` (novo) |
| **I16** | `scripts/mutation-securefs.py`: mutantes declarativos (AST/regex) sobre `securefs.py` (os 8 do QA + `0o600→0o644`, `0o077→0`, remover `O_NOFOLLOW`/`O_EXCL`, `st_uid !=→==`, `S_ISREG` negado, remover `fsync`/`fchmod`/`unlink` de limpeza, `BaseException→Exception`, `min_bytes`, prefixo `BAK_`). Cada mutante roda numa cópia temporária do pacote em `PYTHONPATH` (precede o `.pth` editável) com `pytest` dos testes de securefs e timeout; offline; sobrevivente só com justificativa em tabela `EQUIVALENT`; sai ≠ 0 com sobrevivente injustificado. Executar **por último** (depende do `securefs.py` final). | `scripts/mutation-securefs.py` |

### Decisões do Architect a rever pelo usuário (todas dentro da política já confirmada; nenhuma irreversível)
- **[A5]** Credencial symlinkada/não-regular no sandbox → **pular a cópia + aviso** (não abortar o daemon); alternativa `SandboxError` quebraria quem versiona `~/.claude.json` por symlink de dotfiles.
- **[A6]** `approval.key` publicada por `tmp + link`; sem suporte a `link` ⇒ fatal (fail-closed) em vez de cair em `O_EXCL` direto (que reabre a janela leitor-vê-vazio).
- **[A7]** `Database` passa a **recusar** `state.db`/satélite symlinkado ou de outro dono e a aplicar `fchmod 0700` por fd no diretório pai (paridade com o `chmod` atual, agora sem seguir link e fatal se dono ≠ uid).
- **[A8]** Backup de rollback **preservado** (prefixo próprio, nunca limpo automaticamente) quando o estado fica divergente ou após kill entre os `replace`: troca "limpeza automática" por "não perder o único cópia dos segredos antigos".
- **[A9]** `config.yaml` criado por `init`/`add-repo` passa a ser 0600 (atômico).
- **[A10]** Daemon aplica `fchmod 0700` (com aviso) ao home ao tocar a chave se estiver frouxo (D3 dizia "loader não muta"; a chave é a raiz de confiança, então a correção vale aqui).

### Ordem e grupos paralelos (arquivos disjuntos)
**Onda 1** (paralela; nenhum depende de outro):
- **G1 — securefs core** (I1 API chave/estado/`remove_if_same`/`copy_regular_file`, I3 `home_path`, I4, I8): `src/cve_agent/securefs.py`, `tests/test_securefs.py`, `tests/test_setup_commit.py`, `tests/test_securefs_key.py` (novo).
- **G2 — auditoria de deps** (I5): `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, `scripts/audit_report.py`, `tests/test_audit_deps.py`.
- **G3 — docs/tooling** (I9 README, I14 `check.sh`): `README.md`, `scripts/check.sh`, `tests/test_gitignore.py`, `tests/test_readme.py`.
- **G4 — diagnostics** (I12 helper): `src/cve_agent/diagnostics.py`, `tests/test_diagnostics.py`.
- **G5a — detector do guardrail** (I11; **sem** mexer em `HOME_MODULES`/`KNOWN_DEBT` ainda): `tests/test_securefs_guardrail.py`.

**Onda 2** (paralela; depende de G1; G8 também de G4):
- **G6 — tokens/runtime/main** (I1 chave + `init`/`add-repo`): `src/cve_agent/approvals/tokens.py`, `src/cve_agent/runtime.py`, `src/cve_agent/main.py`, `tests/test_approvals.py`, `tests/test_cli.py`, `tests/test_approval_key.py` (novo).
- **G7 — config/database** (I1, I3): `src/cve_agent/config.py`, `src/cve_agent/database.py`, `tests/test_config.py`, `tests/test_database.py`.
- **G8 — setup_wizard** (I2, I7, I10, I12 wiring, I13, mover `_check_state_files`, I15): `src/cve_agent/setup_wizard.py`, `tests/test_setup_wizard.py`, `tests/test_setup_errors.py`, `tests/test_setup_loader.py`, `tests/test_setup_e2e.py` (novo), `tests/test_env_roundtrip.py` (novo).
- **G9 — sandbox** (I6): `src/cve_agent/sandbox.py`, `tests/test_sandbox_credentials.py` (novo).

**Onda 3** (paralela entre si; depende da onda 2):
- **G5b** — `tests/test_securefs_guardrail.py`: `HOME_MODULES += config.py, main.py, runtime.py, database.py, approvals/tokens.py, sandbox.py`; `KNOWN_DEBT = ()` + teste `KNOWN_DEBT == ()`; allowlist com trechos.
- **G10 — mutation** (I16): `scripts/mutation-securefs.py`.
- **Join (Developer principal):** `ruff format .` repo inteiro → `scripts/check.sh` → cobertura (≥93% total, `securefs` ≥90%) → evidências → `em-verificacao`.

### Riscos / pontos para o 🔒 Security (threat modeling antes da implementação)
1. **`approval.key` (SEC-013)**: forja de tokens de aprovar/negar; corrida criação×leitura (publicação `tmp+link`); validação hex/tamanho sem vazar posição/conteúdo; chave frouxa/dono alheio/FIFO/symlink/dangling; rotação invalida links pendentes (mensagem); `fix_mode` em runtime [A10]; `link` indisponível ⇒ fatal [A6]; `KeyFileError` sem `__context__`.
2. **`Database`/SQLite**: aceitar o resíduo "connect por caminho" (D16)? Eficácia do recheck de inode pós-connect; satélites herdam 0600 do principal; `fchmod` no diretório pai de caminho arbitrário [A7]; carga por requisição; quebra de quem usa `state.db` symlinkado.
3. **`.env`**: conjunto de separadores derivado do próprio `splitlines` (cobre versões futuras); guarda de ida e volta; valor com `\x85`/` ` já gravado em `.env` antigo (o parser continua dividindo — comportamento seguro, valor truncado/ignorado).
4. **Rollback**: inferência de fase pelo FS (sem flag) e `KeyboardInterrupt` duplo; **retenção de segredos antigos** no backup preservado [A8] (0600, nome citado, aviso na próxima execução); remoção de `state.db` só com inode idêntico (não apagar DB alheio/concorrente).
5. **Sandbox**: cópia sem seguir link do arquivo, mas **pai seguido**; limite de tamanho; skip vs abort [A5]; arquivo 0600 em dir 0700 descartável; nenhuma credencial em log.
6. **`CVE_AGENT_DEBUG=1`**: o que ainda vaza (caminhos/linhas, nome da classe); garantir que mensagem/`args`/locals/`__cause__` nunca saem; valor exato `"1"`.
7. **`audit-deps.sh`**: `$PYTHON` controlado pelo chamador; parser de JSON fail-closed (JSON ausente/ inválido ⇒ 4); cache descartável (sem mascarar falta de rede); regex ASCII.
8. **Guardrail**: heurística de receptor (falsos negativos aceitos?); allowlist por trecho; `KNOWN_DEBT` vazia como invariante.
9. **`config.load_raw`/`init`/`add-repo`**: `--config` fora do home (sem exigir dono; sem `fchmod`), arquivo novo 0600, recusa de symlink em `config.yaml`.

### Emendas E1–E9 do threat modeling (pós `security-review.md`, SEC-018..039) — **prevalecem sobre a tabela acima**
Todas viáveis; nenhuma exigiu alternativa. ADR 001 emendado (D13 nota, D14–D20) e marcado **Aceito (rev. 3 emendada)**; sem contradição entre texto-base e emendas (os trechos conflitantes foram reescritos ou marcados "prevalece").

| Emenda | Mudança no desenho | SEC → decisão |
|---|---|---|
| **E1** `approval.key` | Sem `st_nlink`; laço `EEXIST` ≤ 3 (dangling nunca cria o alvo); hex por `re.fullmatch(r"[0-9a-fA-F]{64,}\n?")` (sem `fromhex`); `KeyFileError` levantada **fora** de `except`; `unlink` imediato do tmp em `finally`; `link` indisponível ⇒ fatal com procedimento manual (`openssl rand -hex 32 > approval.key && chmod 600`); `fix_mode` só no home exato, aviso 1×/processo, **nunca** no caminho de requisição; compat de dono (A12) no README; `ApprovalServer` fail-closed (500 genérico, sem decisão aplicada) ⇒ **`approvals/server.py` entra no G6**. | SEC-018/019/020/023 → D15 |
| **E2** `Database` | Pré-criação com `O_EXCL|O_NOFOLLOW|O_NONBLOCK` (prova "criado por mim"; `EEXIST` ⇒ reabre sem `O_CREAT`, "preexistente"); `fchmod 0700` do pai **só no home exato**; outro pai ⇒ `open_dir_plain(create, require_owner=True)` sem chmod (**`open_dir_plain` ganha `require_owner`**, padrão `False` para não quebrar `--config`); `Database(path, *, harden_parent=False)` ligado só por `main`/`runtime`/setup (nunca pelo `server`/`service` por requisição); satélites regulares `fchmod 0600`; `connect(abspath)`; recheck antes de `_migrate`; fds e conexão fechados em todo caminho de erro (teste 1000 falhas / `/proc/self/fd`); resíduo ampliado (troca-destroca, hardlink). `Database` retorna/expõe "criado por mim" para o setup. | SEC-021/022 → D16 |
| **E3** `.env` | Recusa = `len(("a"+v+"b").splitlines()) != 1` (runtime) ∨ C0/C1 ∨ U+2028/9 ∨ substituto isolado ∨ `'` (`\t` também cai); `_merge_env` valida **valores existentes** (erro cita só a chave, arquivo intacto); roundtrip via `write_env_file → secure_read → load_env_file`; teste varre `0..sys.maxunicode`. | SEC-024/025 → D17 |
| **E4** rollback | `create_tmp(prefix=…)`; `BAK_PREFIX` em hardlink **e** cópia; backup 0600/dono uid; fase por `fstatat` (erro/inesperado ⇒ divergente + backup preservado); sem `.env` anterior ⇒ `remove_if_same` por identidade do `tmp_env`; aviso de backups no **início do wizard** (nomes validados por `^\.cve-agent-rollback-[0-9a-f]{16}$`, ≤ 5, Rich `escape`, `quote_path`); remoção de `state.db` só com "criado por mim" (O_EXCL) + inode igual; satélites só `S_ISREG`/principal removido; README documenta retenção. Testes de invariantes: `KeyboardInterrupt` em (a) antes do 1º replace, (b) logo após, (c) entre, (d) após o 2º, (e) 2ª interrupção no rollback; falha de `fstatat` ⇒ divergente (insumo OM-SEC-7 → `tests/test_commit_pair_invariants.py` no G1). | SEC-026..029 → D18 |
| **E5** debug | Caminho relativo ao pacote/basename; nunca `.line`/`__notes__`/`OSError.filename`/`__cause__`; passa por `_redact`; só `"1"` exato. | SEC-032 → D19 |
| **E6** sandbox | `O_NONBLOCK` na origem; limites por arquivo (`.credentials.json` ≤ 1 MiB, `.claude.json` ≤ 16 MiB); destino `O_EXCL|O_NOFOLLOW` 0600 + fchmod; parcial removido; aviso nomeia o arquivo pulado. `copy_regular_file` recebe `max_bytes` por chamada. | SEC-030 → D20 |
| **E7** audit-deps | `-I -m pip_audit`, `--timeout`, `mktemp -d` 0700, `command -v` ⇒ 3, pins por regex, regras de exit 0 estritas (deps não vazio, todos os pins no JSON, sem `skip_reason`, `vulns` lista), JSON > 5 MiB/NaN ⇒ 4, vulns com rc 0 ⇒ 1; `audit_ignore.py` `re.ASCII`+`fullmatch`+teto 180 d. Shim de teste precisa tratar `-I -m pip_audit`. | SEC-033/034 → D13 nota |
| **E8** guardrail | Defesa em profundidade (declarada); cobre `open`/`io.open`/`os.fdopen`/`shutil.*`/`tempfile.*`/`sqlite3.connect` (allowlist só em `database.py`), aliases, `getattr(os,…)`; varre **todo** `src`; allowlist por `ast.unparse` + contagem, teto **6**; `KNOWN_DEBT == ()`. | SEC-035 → D14 |
| **E9** `home_path` | `.strip()` só para decidir vazio (valor usado inalterado); `HOME` indefinido ⇒ erro fixo; `load_raw`: `YAMLError` ⇒ mensagem fixa com linha/coluna, symlink ⇒ "use o caminho real" [A16]; `main._fail` com `rich.markup.escape`; `SecureFsError` capturado em todos os pontos de `build_runtime`/`load_raw`/`Database`; `build_runtime` libera `http` em qualquer exceção. | SEC-036/037/038/039 → D14 |

**Mudanças de grupos/ondas (para o TL):**
- **G1** cresce: `create_tmp(prefix)`, `BAK_PREFIX`, `remove_if_same`, fase por `fstatat`, `open_dir_plain(require_owner)`, "criado por mim" (pré-criação `O_EXCL`), `load_or_create_key` com laço ≤ 3 e regex; **+ `tests/test_commit_pair_invariants.py` (novo)**. Continua onda 1 e é o gargalo (alocar o Developer mais cuidadoso; pode dividir testes e código em dois subgrupos *somente* se o TL separar `tests/` de `src/`, o que não paraleliza — manter um dono).
- **G6** ganha `src/cve_agent/approvals/server.py` (+ `tests/test_approvals.py`, já seu): 500 genérico fail-closed.
- **G7** (`database.py`, `config.py`): `harden_parent`, protocolo E2 completo, `load_raw` com mensagens fixas; sem novos arquivos.
- **G8** (`setup_wizard.py`): validação de valores existentes (E3), aviso de backups no início (E4), `_redact` no debug (E5), uso do "criado por mim" retornado pelo `Database`.
- **G2** (audit): `scripts/audit_report.py` implementa as regras estritas de E7.
- **G3**: README também documenta retenção do backup (A8), 0600 do config (A9), home de outro uid fatal (A12), compat de symlink do `config.yaml` (A16). `CHANGELOG` só se já existir (Ops).
- **G5a/G5b**: detector ampliado (aliases, `sqlite3.connect`, `getattr`) — maior que o estimado; manter onda 1 (detector) + onda 3 (listas).
- **Ondas inalteradas** (1: G1∥G2∥G3∥G4∥G5a · 2: G6∥G7∥G8∥G9 · 3: G5b∥G10 → join). Dependência nova explícita: **G7 e G8 dependem do contrato "criado por mim"/`require_owner` do G1**; **G6 depende de `load_or_create_key`**.
- Insumos de Compound registrados pelo Security: OM-SEC-7..10 (não entram nesta task; OM-SEC-7 foi incorporado como teste de invariantes no G1).

## Checklist de Implementação (TL)

**Regras para todos os Developers e subagentes (obrigatórias):**
- Interpretador: `.venv/bin/python` (o comando `python` não existe). Ex.: `.venv/bin/python -m pytest <arquivo> -q`, `.venv/bin/python -m ruff check <arquivo>`.
- **TDD com red comprovado:** em cada item, escreva o teste primeiro, rode e **cole a saída vermelha real** em `## Evidências` (ou no relatório do subagente) antes de implementar; depois cole o verde. Item sem red colado não pode ser marcado `[x]`.
- **Relatório final de subagente (nunca vazio):** itens concluídos, lista de arquivos alterados, saída real (red e green) dos testes do escopo. Relatório sem arquivos/saídas = grupo não entregue.
- Subagente de grupo roda só os testes do seu escopo; a suíte completa é rodada uma vez no join da onda.
- **Manifestos/lockfiles:** nenhum item prevê alterar `pyproject.toml`/lockfile (sem dependência nova). Se algum item precisar alterá-los, passa pela skill `dependency-lock` antes.
- Sem push, sem deploy, sem commit nesta fase. Nunca logar/exibir valores de segredo; sentinelas só em testes.
- Desenho de referência: `## Notas do Architect` (**emendas E1–E9 prevalecem**), ADR 001 (D13–D20), `security-review.md` (SEC-018..039, cada requisito já traz os testes sugeridos).
- Contrato G1→G6/G7/G8/G9: nomes de API acordados em T009 (registrar assinaturas em `## Decisões Técnicas`); onda 2 só começa após T009.

### Onda 1 (paralela: G1 ∥ G2 ∥ G3 ∥ G4 ∥ G5a)

### Grupo G1 — securefs core · arquivos: `src/cve_agent/securefs.py`, `tests/test_securefs.py`, `tests/test_setup_commit.py`, `tests/test_securefs_key.py` (novo), `tests/test_commit_pair_invariants.py` (novo) · depende de: — · **dono único (gargalo)**
- [x] **T001** [P1] `home_path()` (I3/E9): vazio/espaços/`\t` ⇒ home padrão (valor usado inalterado; `.strip()` só decide vazio); relativo ⇒ `abspath`; `HOME` indefinido ⇒ erro fixo. Teste primeiro em `tests/test_securefs.py` (`""`, `"   "`, `"\t"`, `/tmp/x`, HOME ausente). Verif.: `.venv/bin/python -m pytest tests/test_securefs.py -k home_path -q`. [CA-4, SEC-037]
- [x] **T002** [P1] `open_dir_plain(parent, create, require_owner=False)` e `check_state_files` (sobe de `setup_wizard._check_state_files`: `fstatat` sem seguir link; regular; dono = uid; inclui dangling e `-wal/-shm/-journal`). Teste primeiro: dono alheio via monkeypatch `geteuid`, symlink, dangling, FIFO com timeout de 5 s. Verif.: `pytest tests/test_securefs.py -k "open_dir_plain or state_files" -q`. [SEC-021, SEC-022]
- [x] **T003** [P1] `create_tmp(prefix=…)`, `BAK_PREFIX=".cve-agent-rollback-"` (≠ `TMP_PREFIX`); `remove_orphans` nunca remove `BAK_PREFIX`. Teste primeiro em `tests/test_setup_commit.py`: backup com mtime > 1 h sobrevive; `os.link` monkeypatchado (EPERM) ⇒ fallback de cópia também usa `BAK_PREFIX`. Verif.: `pytest tests/test_setup_commit.py -k "orphan or rollback_prefix" -q`. [CA-5, SEC-026]
- [x] **T004** [P1] Backup 0600 e dono = uid (`fchmod` por fd mesmo se o `.env` antigo era 0644); mensagem "divergente" cita só o **nome** do backup (regex `^\.cve-agent-rollback-[0-9a-f]{16}$`, sem conteúdo); aviso fixo no início de `commit_pair` se há `BAK_PREFIX*` anterior (nome citado). Teste primeiro (`.env` 0644 ⇒ backup sem bits 077; sentinela ausente da mensagem). Verif.: `pytest tests/test_setup_commit.py -q`. [CA-5, SEC-026, SEC-028]
- [x] **T005** [P1] `commit_pair` (I8/E4): `try/except BaseException` cobre os dois `replace`; fase inferida por `fstatat` de `tmp_env`/`tmp_cfg` (erro/estado inesperado ⇒ divergente + backup preservado); sem `.env` anterior ⇒ `remove_if_same` por identidade do `tmp_env`. Teste primeiro em `tests/test_commit_pair_invariants.py` (parametrizado): `KeyboardInterrupt` (a) antes do 1º replace, (b) logo após, (c) entre, (d) após o 2º, (e) 2ª interrupção no rollback; falha de `fstatat` ⇒ divergente; arquivo alheio criado em `.env` na janela não é removido; invariante `(env_antigo,cfg_antigo) | (novo,novo) | divergente+backup`. Verif.: `pytest tests/test_commit_pair_invariants.py tests/test_setup_commit.py -q`. [CA-9, SEC-027, SEC-029, OM-SEC-7]
- [x] **T006** [P1] Primitivas "criado por mim": `precreate_state_file(dfd, name)` (`O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, 0600, `fchmod`; `EEXIST` ⇒ reabre sem `O_CREAT`, marca preexistente; valida `S_ISREG`+uid) devolvendo `(created, ident)`; `remove_if_same(dfd, name, ident)` (satélites só `S_ISREG`; symlink satélite é desvinculado como link). Teste primeiro: preexistente sobrevive; inode trocado sobrevive; `EEXIST` concorrente não removido. Verif.: `pytest tests/test_securefs.py -k "precreate or remove_if_same" -q`. [CA-8, SEC-021, SEC-029]
- [x] **T007** [P1] `KeyFileError(SecureFsError)` + `load_or_create_key(dfd, name, min_bytes=32)`: `secure_read(require_owner=True, forbid_mode_bits=0o077, max_bytes=4096)`; `re.fullmatch(r"[0-9a-fA-F]{64,}\n?")`; `KeyFileError` levantada **fora** de `except`; criação `create_tmp` + `os.link` + `unlink` do tmp em `finally`; laço `EEXIST` ≤ 3 (dangling nunca cria o alvo); `link` indisponível (EPERM/ENOTSUP/EXDEV) ⇒ fatal com procedimento manual (`openssl rand -hex 32 …`); `open_home(create=True, fix_mode=True)` só no home exato, aviso 1×/processo. Teste primeiro em `tests/test_securefs_key.py`: parametrizado por defeito (symlink, dangling ⇒ alvo não criado, FIFO c/ timeout, dir, dono, bits, vazio, curto, não-hex, não-UTF-8, >4 KiB), sentinela ausente de `str/repr/args`, `__cause__`/`__context__` None, mensagens idênticas p/ posição do char inválido, chave antiga 64 hex sem `\n` aceita (A4), home 0755→0700 + aviso, pai inalterado, `KeyboardInterrupt` entre link e unlink remove tmp. Verif.: `pytest tests/test_securefs_key.py -q`. [CA-1, SEC-018, SEC-019, SEC-020]
- [x] **T008** [P1] `copy_regular_file(src, dst_dfd, dst_name, max_bytes)`: origem `O_NOFOLLOW|O_NONBLOCK` (pai seguido), `fstat` no mesmo fd (`S_ISREG`, dono = uid), leitura limitada, destino `O_CREAT|O_EXCL|O_NOFOLLOW` 0600 + `fchmod`, parcial removido em falha. Teste primeiro: symlink final (alvo não lido), FIFO (timeout), dir, dono alheio, acima do limite, pai symlink copia, modo 0600 com `umask 0`. Verif.: `pytest tests/test_securefs.py -k copy_regular -q`. [CA-7, SEC-030]
- [x] **T009** [P1] Fechamento do G1: rodar `pytest tests/test_securefs.py tests/test_securefs_key.py tests/test_setup_commit.py tests/test_commit_pair_invariants.py --cov=cve_agent.securefs` (cobertura `securefs` ≥ 90%); `ruff check` + `mypy src/cve_agent/securefs.py`; registrar em `## Decisões Técnicas` as assinaturas finais (contrato para G6/G7/G8/G9). Verif.: saída colada em Evidências.

### Grupo G2 — auditoria de deps · arquivos: `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, `scripts/audit_report.py` (novo), `tests/test_audit_deps.py` · depende de: —
- [x] **T010** [P1] `audit_ignore.py`: `re.ASCII` + `fullmatch`, dígitos Unicode ⇒ exit 2, teto de 180 dias de expiração. Teste primeiro (ID/data com dígitos Unicode; expiração distante). Verif.: `pytest tests/test_audit_deps.py -k ignore -q`. [CA-6, SEC-034]
- [x] **T011** [P1] `scripts/audit_report.py` (helper testável): regras estritas E7 — exit 0 só se rc 0 ∧ JSON válido ∧ `dependencies` não vazio ∧ todos os pins no JSON (nome normalizado) ∧ sem `skip_reason` ∧ `vulns` é lista; vulns ⇒ 1 (mesmo com rc 0); JSON ausente/malformado/`NaN`/>5 MiB/rc≠0 sem vulns ⇒ 4. Teste primeiro: rc0+`[]` ⇒ 4, pin ausente ⇒ 4, `skip_reason` ⇒ 4, truncado ⇒ 4, rc1 sem vulns ⇒ 4, vulns rc0 ⇒ 1. Verif.: `pytest tests/test_audit_deps.py -k report -q`. [CA-6, SEC-033]
- [x] **T012** [P1] `audit-deps.sh`: `PY="${PYTHON:-python3}"`, `command -v` senão exit 3, `"$PY" -I -m pip_audit --strict --no-deps --disable-pip -r … --format json -o … --timeout … --cache-dir`, `mktemp -d` 0700 + `trap rm -rf`, pins por regex `^[A-Za-z0-9._-]+==[A-Za-z0-9._!+-]+$`, sem `eval`/`grep` de texto; classificação via `audit_report.py`. Teste primeiro com shim (`PYTHON=<shim>` que trata `-I -m pip_audit`, offline) cobrindo 0/1/2/3/4, `PYTHON` inexistente ⇒ 3, `pip_audit.py` plantado no cwd não executa. Verif.: `pytest tests/test_audit_deps.py -q`. Uma execução real do script (rede) fica para evidência no join. [CA-6, SEC-033, SEC-034]

### Grupo G3 — docs/tooling · arquivos: `README.md`, `scripts/check.sh` (novo), `tests/test_gitignore.py`, `tests/test_readme.py` · depende de: —
- [x] **T013** [P2] README (I9 + docs de comportamento): auditoria usa os pins do ambiente (sem "ambiente instalado"); retenção do backup de rollback [A8]; `config.yaml` 0600 [A9]; home de outro uid é fatal [A12]; `config.yaml` symlink recusado [A16]; `check.sh`; `CVE_AGENT_HOME` vazio. Teste primeiro em `tests/test_readme.py` (strings-chave presentes / "ambiente instalado" ausente). Verif.: `pytest tests/test_readme.py -q`. [CA-10, SEC-028, SEC-039]
- [x] **T014** [P2] `scripts/check.sh` (`set -euo pipefail`; `"${PYTHON:-python3}" -m ruff check .`, `ruff format --check .`, `mypy src`, `pytest`), executável; `ruff format tests/test_gitignore.py`. Teste primeiro: `test_readme` verifica menção a `scripts/check.sh` e que o arquivo existe/é executável. Verif.: `.venv/bin/python -m ruff format --check tests/test_gitignore.py` e `bash -n scripts/check.sh`. (Execução completa no join.) [CA-14]

### Grupo G4 — diagnostics · arquivos: `src/cve_agent/diagnostics.py` (novo), `tests/test_diagnostics.py` (novo) · depende de: —
- [x] **T015** [P2] `safe_trace(exc) -> str`: classe + `arquivo:linha em função` por frame (caminho relativo ao pacote/basename), **sem** mensagem, `args`, `__notes__`, `OSError.filename/strerror`, `.line`, locals, `__cause__`. Ativação por helper `debug_enabled()` só com `CVE_AGENT_DEBUG == "1"` exato. Teste primeiro: sentinela em mensagem/`args`/local/`__cause__`/`__notes__`/`OSError.filename`; `"true"`, `"0"`, `"11"`, `" 1"` ⇒ desligado. Verif.: `pytest tests/test_diagnostics.py -q` + `mypy src/cve_agent/diagnostics.py`. [CA-13, SEC-032]

### Grupo G5a — detector do guardrail · arquivos: `tests/test_securefs_guardrail.py` · depende de: — (não mexe em `HOME_MODULES`/`KNOWN_DEBT`)
- [x] **T016** [P1] Detector (I11/E8) parte 1: atributos de `Path(...)` com **evidência de receptor** (`read_text/write_text/read_bytes/write_bytes/chmod/touch/unlink/mkdir/rmdir/symlink_to/hardlink_to` em qualquer receptor; `open/replace/rename` só com receptor Path: `Path(...)`, `a / b`, nome atribuído de expressão-Path, parâmetro anotado `Path`/`PathLike`); `os.*` por caminho (`open replace rename unlink remove mkdir makedirs rmdir link symlink chmod chown truncate utime`); detector devolve `(linha, função, tipo, trecho)`. Teste primeiro: um caso sintético por violação e um de "código limpo" (`str.replace` não acusa); atualizar `test_detector_informa_linha_e_funcao`. Verif.: `pytest tests/test_securefs_guardrail.py -q`. [CA-12]
- [x] **T017** [P1] Detector parte 2: `open` builtin, `io.open`, `os.fdopen`, `shutil.{copy*,move,rmtree}`, `tempfile.*`, `sqlite3.connect`, aliases (`import os as o`, `from os import open as x`, `Path as P`), `getattr(os, "...")`; varre **todos** os `.py` de `src`; allowlist por `(módulo, função, tipo, ast.unparse da chamada, contagem, motivo)` com teto 6, entrada obsoleta falha, trecho divergente = violação; docstring declara "defesa em profundidade". `KNOWN_DEBT` permanece como está nesta onda (suíte verde). Teste primeiro: caso sintético por contorno e por violação. Verif.: `pytest tests/test_securefs_guardrail.py -q`. [CA-12, SEC-035]

### Join da onda 1 (Developer principal)
- [x] **J1** Suíte completa `.venv/bin/python -m pytest -q` + `ruff check .` + `mypy src` sobre o código integrado; consolidar Evidências/Arquivos Alterados; só então liberar a onda 2 (contrato T009 registrado).

### Onda 2 (paralela: G6 ∥ G7 ∥ G8 ∥ G9) — depende de G1 (e G8 também de G4)

### Grupo G6 — chave/runtime/main/server · arquivos: `src/cve_agent/approvals/tokens.py`, `src/cve_agent/runtime.py`, `src/cve_agent/main.py`, `src/cve_agent/approvals/server.py`, `tests/test_approvals.py`, `tests/test_cli.py`, `tests/test_approval_key.py` (novo) · depende de: G1
- [x] **T018** [P1] `tokens.load_or_create_secret(home: Path)` (assinatura mantida) delega a `securefs.load_or_create_key`; remove E/S por caminho. Teste primeiro em `tests/test_approval_key.py`: chave válida existente aceita (A4); defeitos ⇒ `KeyFileError` fixa; 16 processos com barreira ⇒ mesma chave, arquivo único 0600, sem `.cve-agent-tmp-*`; leitor em laço nunca vê arquivo vazio/parcial. Verif.: `pytest tests/test_approval_key.py tests/test_approvals.py -q`. [CA-1, SEC-018, SEC-019, SEC-020]
- [x] **T019** [P1] `runtime.build_runtime`: libera `http` em qualquer exceção; `SecureFsError` propaga sem traceback de dados. Teste primeiro (chave inválida ⇒ `http` fechado; sem `ResourceWarning`). Verif.: `pytest tests/test_cli.py -k runtime -q`. [SEC-038]
- [x] **T020** [P1] `main.py`: `_fail` com `rich.markup.escape`; captura `SecureFsError` em todos os pontos (`build_runtime`, `load_raw`); `init`: `open_dir_plain(config.parent, create=True)` + existência por `fstatat_nofollow` + `write_atomic` 0600; `add-repo` com `write_atomic`; `config.yaml` symlink recusado com mensagem "use o caminho real" [A16]. Teste primeiro em `tests/test_cli.py`: `CVE_AGENT_HOME` com `[bold]`/`[/x]` ⇒ erro limpo, exit 1, sem traceback; `init --force` em symlink recusa e alvo inalterado; novo config 0600 com `umask 0`. Verif.: `pytest tests/test_cli.py -q`. [SEC-038, SEC-039]
- [x] **T021** [P1] `approvals/server.py`: `SecureFsError`/`sqlite3.Error` no handler ⇒ 500 genérico, sem traceback, sem `decide_approval` aplicado; sem `fix_mode` nem aviso no caminho de requisição. Teste primeiro: `Database` que levanta ⇒ 500 fixo, linha `approvals` inalterada, modo do home inalterado. Verif.: `pytest tests/test_approvals.py -q`. [SEC-023, SEC-020]

### Grupo G7 — config/database · arquivos: `src/cve_agent/config.py`, `src/cve_agent/database.py`, `tests/test_config.py`, `tests/test_database.py` · depende de: G1
- [x] **T022** [P1] `config.py`: `home_dir()` delega a `securefs.home_path()`; `load_raw` via `open_dir_plain` + `secure_read(max_bytes=1 MiB, require_owner=False)`; `SecureFsError → ConfigError` fixo; `YAMLError` ⇒ mensagem fixa com linha/coluna (`problem_mark`), sem trecho; symlink ⇒ "use o caminho real". Teste primeiro: YAML inválido com sentinela ausente da mensagem; `CVE_AGENT_HOME=""` ⇒ padrão. Verif.: `pytest tests/test_config.py -q`. [CA-4, SEC-036, SEC-037]
- [x] **T023** [P1] `Database(path, *, harden_parent=False)` parte 1: pai por `open_dir_plain(create, require_owner=True)`; `fchmod 0700` **só** com `harden_parent=True` e pai = home exato; `check_state_files` no principal e satélites; remover `Path.parent.mkdir/chmod` e `Path(path).chmod`. Teste primeiro: `state.db` symlink ⇒ recusado e **hash do alvo inalterado**; dangling; FIFO (timeout); `-wal` symlink; dono alheio; pai 0755 de outro diretório permanece 0755; `Database("state.db")` relativo não altera o cwd; `:memory:` inalterado. Verif.: `pytest tests/test_database.py -q`. [CA-2, SEC-021, SEC-022]
- [x] **T024** [P1] `Database` parte 2: pré-criação via `securefs.precreate_state_file`; `connect(abspath)`; recheck `(st_dev, st_ino)` antes de `_migrate` (divergência ⇒ fecha conexão + `SecureFsError` fixo); satélites regulares `fchmod 0600`; fds e conexão fechados em todo caminho de erro. Teste primeiro: `sqlite3.connect` monkeypatchado que troca o nome ⇒ detectado e nenhum byte escrito no impostor; 1000 falhas seguidas ⇒ contagem de `/proc/self/fd` constante; satélite criado após uso 0600. Verif.: `pytest tests/test_database.py -q`. [SEC-021]

### Grupo G8 — setup_wizard · arquivos: `src/cve_agent/setup_wizard.py`, `tests/test_setup_wizard.py`, `tests/test_setup_errors.py`, `tests/test_setup_loader.py`, `tests/test_setup_e2e.py` (novo), `tests/test_env_roundtrip.py` (novo) · depende de: G1, G4
> Decisão do TL: G8 usa **apenas** as primitivas de `securefs` (T006) para "criado por mim"; não depende de atributo novo de `Database` (G7 roda em paralelo). A integração `Database`↔wizard fica no J2.
- [x] **T025** [P1] `.env` (I2/E3): `_BAD_VALUE`/validação = `len(("a"+v+"b").splitlines()) != 1` ∨ C0/C1 ∨ U+2028/9 ∨ substituto isolado ∨ `'` ⇒ `SetupError` fixo sem eco; guarda `_parse_env(render) == merged`; `_merge_env` valida valores existentes (erro cita só a chave, arquivo intacto). Teste primeiro em `tests/test_env_roundtrip.py`: varre `0..sys.maxunicode` deriva `splitlines` e exige recusa; ida e volta `write_env_file → secure_read → load_env_file` parametrizada; substituto isolado ⇒ `SetupError` (não `UnicodeEncodeError`); `.env` legado com `\x0b` ⇒ erro com nome da chave. Verif.: `pytest tests/test_env_roundtrip.py tests/test_setup_wizard.py -q`. [CA-3, SEC-024, SEC-025]
- [x] **T026** [P1] `prepare_db`/commit (I7/E4): registra "criado por mim" (T006) e `(dev,ino)`; em falha após `before_commit` (commit_pair ou ramo sem segredos) remove `state.db` e satélites só via `remove_if_same`; DB preexistente nunca removido (nem em `BaseException`); aviso de backups `BAK_PREFIX*` no **início** do wizard (nomes validados por regex, ≤ 5, Rich `escape`, `quote_path`). Teste primeiro: `listdir(home)` volta ao estado anterior; preexistente/inode trocado/`EEXIST` sobrevivem; arquivo plantado com ANSI/markup não aparece na saída. Verif.: `pytest tests/test_setup_wizard.py tests/test_setup_loader.py -q`. [CA-8, SEC-028, SEC-029]
- [x] **T027** [P2] Diagnóstico e limpeza (I10/I12/E5): remover `assert ref.path is not None` (estreitamento real); `run_wizard` monta `safe_trace` **dentro** do `except`, passa por `_redact`, emite fora (`__context__ is None`); padrão byte a byte inalterado. Teste primeiro em `tests/test_setup_errors.py`: traceback com `traceback.format_exception` real; sentinela ausente com `CVE_AGENT_DEBUG=1`. Verif.: `pytest tests/test_setup_errors.py -q`. [CA-11, CA-13, SEC-032]
- [x] **T028** [P2] `write_env_file` (I13): docstring "API pública estável; sem uso em produção" + teste de caracterização; `setup_wizard._check_state_files` substituído por `securefs.check_state_files`. Verif.: `pytest tests/test_setup_wizard.py -q`. [CA-14]
- [x] **T029** [P1] E2E (I15): `tests/test_setup_e2e.py` com subprocess real (`python -m cve_agent …`, `CVE_AGENT_HOME` temporário, `git` simulado no `PATH`, `sitecustomize.py` de teste em `PYTHONPATH` que falha o 2º `os.replace` e grava o `os.environ` no `atexit`); sentinela ausente de stdout/stderr/dump do environ; `.env`/`listdir(home)` restaurados. Verif.: `pytest tests/test_setup_e2e.py -q`. [CA-15]

### Grupo G9 — sandbox · arquivos: `src/cve_agent/sandbox.py`, `tests/test_sandbox_credentials.py` (novo) · depende de: G1
- [x] **T030** [P1] `cli_profile`: `securefs.copy_regular_file` (`.credentials.json` ≤ 1 MiB; `.claude.json` ≤ 16 MiB); recusa/falha ⇒ pula a cópia com `log.warning` fixo que **nomeia o arquivo** (sem conteúdo) [A5]; remover `shutil.copyfile` e `os.chmod` por caminho. Teste primeiro: symlink final ⇒ não copiado e alvo não lido; FIFO (timeout); dir; dono alheio; acima do limite; pai symlink copia; 0600 com `umask 0`; sem `shutil`/`os.chmod` em `sandbox.py`. Verif.: `pytest tests/test_sandbox_credentials.py -q`. [CA-7, SEC-030]

### Join da onda 2 (Developer principal)
- [x] **J2** [P1] Integração: ligar `Database(..., harden_parent=True)` apenas em `main.py`/`runtime.py`/setup (nunca em `server`/`service`); adotar o retorno "criado por mim" de `Database` no wizard se existir; ajustar testes legados afetados (ex.: `tests/test_hardening.py`, os que usam `state.db` symlinkado). Rodar suíte completa + `ruff check .` + `mypy src`. Verif.: saída colada; teste: requisição HTTP não altera o modo do home. [SEC-020, SEC-022]

### Onda 3 (paralela: G5b ∥ G10) — depende da onda 2

### Grupo G5b — listas do guardrail · arquivos: `tests/test_securefs_guardrail.py` · depende de: G6, G7, G8, G9
- [x] **T032** [P1] `HOME_MODULES += config.py, main.py, runtime.py, database.py, approvals/tokens.py, sandbox.py`; `KNOWN_DEBT = ()` + teste `KNOWN_DEBT == ()`; allowlist por `ast.unparse` (teto 6; `sqlite3.connect` permitido só em `database.py`; `_EXAMPLE.read_text()` de `main.py` com motivo). Teste primeiro: (red) lista nova com código ainda não migrado falha; (green) após migração passa. Verif.: `pytest tests/test_securefs_guardrail.py -q`. [CA-2, SEC-035]

### Grupo G10 — mutation testing · arquivos: `scripts/mutation-securefs.py` (novo) · depende de: G1 final (rodar após a onda 2)
- [x] **T033** [P2] `scripts/mutation-securefs.py`: mutantes declarativos (AST/regex) — os 8 do QA + `0o600→0o644`, `0o077→0`, remover `O_NOFOLLOW`/`O_EXCL`, `st_uid !=→==`, `S_ISREG` negado, remover `fsync`/`fchmod`/`unlink` de limpeza, `BaseException→Exception`, `min_bytes`, prefixo `BAK_`; cada mutante em cópia temporária do pacote em `PYTHONPATH` com `pytest` dos testes de securefs + timeout; offline; tabela `EQUIVALENT` para sobreviventes justificados; sai ≠ 0 com sobrevivente injustificado. Teste primeiro: `--self-check` com 1 mutante trivial que deve morrer (red sem o mutante registrado). Verif.: `.venv/bin/python scripts/mutation-securefs.py --self-check`.
- [x] **T034** [P2] Executar a mutação completa e colar em Evidências o relatório (mortos/sobreviventes). Sobrevivente injustificado ⇒ **novo teste em `tests/test_securefs*.py`** (única exceção de escrita fora do grupo; coordenar com o join). Verif.: `.venv/bin/python scripts/mutation-securefs.py` ⇒ exit 0. [CA-16]

### Join final (Developer principal)
- [x] **T035** [P1] `ruff format .` no repo inteiro **por último**; `scripts/check.sh` (ruff check + `ruff format --check` + mypy + pytest); cobertura (`--cov=cve_agent` ≥ 93% total, `securefs` ≥ 90%); execução real de `scripts/audit-deps.sh` (rede) colada; `git diff --stat -- pyproject.toml` sem alteração de manifesto (senão `dependency-lock`); consolidar Evidências/Arquivos Alterados; Status `em-verificacao`. [CA-14, CA-17]

### Rastreabilidade
| CA | Tasks | | SEC | Tasks |
|---|---|---|---|---|
| CA-1 | T007, T018 | | SEC-018 | T007, T018 |
| CA-2 | T023, T032 | | SEC-019 | T007, T018 |
| CA-3 | T025 | | SEC-020 | T007, T018, T021, J2 |
| CA-4 | T001, T022 | | SEC-021 | T002, T006, T023, T024 |
| CA-5 | T003, T004 | | SEC-022 | T023, J2 |
| CA-6 | T010, T011, T012 | | SEC-023 | T021 |
| CA-7 | T008, T030 | | SEC-024 | T025 |
| CA-8 | T006, T026 | | SEC-025 | T025 |
| CA-9 | T005 | | SEC-026 | T003, T004 |
| CA-10 | T013 | | SEC-027 | T005 |
| CA-11 | T027 | | SEC-028 | T004, T013, T026 |
| CA-12 | T016, T017 | | SEC-029 | T005, T006, T026 |
| CA-13 | T015, T027 | | SEC-030 | T008, T030 |
| CA-14 | T014, T028, T035 | | SEC-032 | T015, T027 |
| CA-15 | T029 | | SEC-033 | T011, T012 |
| CA-16 | T033, T034 | | SEC-034 | T010, T012 |
| CA-17 | T035 + gates | | SEC-035 | T016, T017, T032 |
| | | | SEC-036 | T022 |
| | | | SEC-037 | T001, T022 |
| | | | SEC-038 | T019, T020 |
| | | | SEC-039 | T013, T020 |

(SEC-031 não existe na numeração do Security. I1–I16 → CA já mapeados na tabela de itens; ADR 001 rev. 3 já feito pelo Architect.)

### Fan-out previsto
- **Implementação:** onda 1 = 5 subagentes Developer (G1..G5a); onda 2 = 4 (G6..G9); onda 3 = 2 (G5b, G10); joins J1/J2/T035 pelo Developer principal (suíte completa uma vez por onda).
- **Verificação (`em-verificacao`):** QA ∥ **Security (obrigatório: segredos/chaves, persistência, entrada→saída, integração de credenciais)** ∥ Review TL, despachados juntos; join do TL.

### Gates
- [x] QA aprovado (`qa-report.md`)
- [x] Security liberado (`security-review.md` — re-auditoria SEC-018..039 sobre `securefs.py`, `database.py`, `tokens.py`, `sandbox.py`, `audit-deps.sh`, `setup_wizard.py`)
- [x] Review aprovado (`review.md`)
- [x] Entrega fechada + DoD validado pelo PO

## Riscos Aceitos
- nenhum

## Evidências
<!-- Saída REAL (red e green) colada pelo Developer. -->

### Onda 1 (G1..G5a, T001–T017) — join J1, 2026-12-07
Suíte completa uma vez sobre o código integrado (`.venv/bin/python -m pytest -q --cov=cve_agent`):
```
683 passed in 31.01s
securefs.py 571 stmts 38 miss 93% · diagnostics.py 100% · TOTAL 3650 stmts 252 miss 93%
```
`ruff check .` → `All checks passed!` · `ruff format --check .` → `150 files already formatted` (repo inteiro, inclui `tests/test_gitignore.py`) · `mypy src` → `Success: no issues found in 50 source files` · `bash -n scripts/check.sh scripts/audit-deps.sh` ok · `pyproject.toml` sem alteração nesta onda.
Por grupo (relatórios com red colado, conferidos no disco pelo join):
- **G1 (T001–T009)** `235 passed` nos 4 arquivos do escopo, securefs 93%; red por item: T001 `6 failed`, T002 erro de coleta, T003/T004 `10 failed`, T005 `4 failed` (bug real da fase por flag no caso (d) corrigido), T006 `12 failed`, T007 erro de coleta, T008 `15 failed`.
- **G2 (T010–T012)** `70 passed`; red: T010 `4 failed`, T011 `2 failed + 33 errors`, T012 `13 failed`. Teto 180 dias (A14); ajuste de teste existente (data 2099 → hoje+30).
- **G3 (T013–T014)** `20 passed`; red `6 failed, 3 passed`.
- **G4 (T015)** `15 passed`, diagnostics 100%; red ImportError na coleta.
- **G5a (T016–T017)** `84 passed`; red `53 failed, 31 passed` (detector antigo × testes novos).

### Onda 2 (G6..G9, T018–T030) — join J2, 2026-12-07
Suíte completa uma vez sobre o código integrado: `790 passed, 1 failed in 25.93s`. A única falha é `tests/test_securefs_guardrail.py::test_modulos_que_tocam_o_home_estao_classificados` (`sandbox.py` ainda fora de `HOME_MODULES`) — **esperada**, é o escopo da G5b (onda 3, T032). `ruff check .` ok · `ruff format --check .` → `154 files already formatted` · `mypy src` → `Success: no issues found in 50 source files`.
Integração do J2: `Database(..., harden_parent=True)` ligado **somente** em `main.py` (4 pontos), `runtime.py` e `setup_wizard.py` (prepare_db); **nunca** em `approvals/server.py`/`service.py` (teste do G6 prova que a requisição HTTP não altera o modo do home). Testes legados ajustados no join: `tests/test_hardening.py::test_secret_file_permissions_are_enforced` (agora `KeyFileError`, contrato A1/D15) e o dublê `boom(path, **kwargs)` de `tests/test_setup_errors.py::test_sqlite_error_is_converted_without_message` (aceita `harden_parent`).
Por grupo (red colado nos relatórios): **G6 (T018–T021)** `43 passed` no escopo; red T018 `10 failed` (FIFO travou o código antigo — o próprio defeito), T019 `2 failed`, T020 `7 failed`, T021 `3 failed`. **G7 (T022–T024)** `39 passed`; red `7 failed` (config) e `15 failed` (database; T023/T024 compartilham um único red). **G8 (T025–T029)** red T025 `10 failed`, T026 `3 failed`, T027 `3 failed`, T028 `1 failed`; T029 e2e passou de primeira e foi validado por mutação (desligar a limpeza do `state.db` ⇒ falha). **G9 (T030)** `10` testes novos; red `7 failed`.

### Onda 3 (G5b, G10, T032–T034) e join final (T035) — 2026-12-07
Gate único do repo: `scripts/check.sh` → ruff check ok · `ruff format --check` ok · `mypy src` ok · `841 passed in 26.66s`. Cobertura (`pytest --cov=cve_agent`): `TOTAL 3842 stmts 230 miss 94%` (baseline 93%); `securefs.py 98%` · `database.py 92%` · `config.py 97%` · `approvals/tokens.py 100%` · `diagnostics.py 100%` · `setup_wizard.py 94%` · `sandbox.py 89%`.
Integridade: `sha256 src/cve_agent/securefs.py = ee9f2394d5df083d…` idêntico ao conferido pelo G10 antes/depois da mutação.
**G5b (T032):** red `3 failed, 89 passed` (main/database/sandbox) → `92 passed`; `KNOWN_DEBT = ()` com teste; `sqlite3.connect` só em `database.py`; allowlist final 6/6 (teto), todas com motivo: `setup_wizard.detect_test_command` e `_read_base` (leituras fora do home), `main.init` (`_EXAMPLE.read_text`), `sandbox.cli_profile` (tempdir descartável, 2 entradas), `database._harden_satellites` (`os.open` **relativo a `dir_fd`** validado, `O_NOFOLLOW`; decisão do join: **aceita**, a re-auditoria do Security deve confirmar).
**G10 (T033/T034):** `scripts/mutation-securefs.py` — 187 mutantes: **178 mortos, 3 timeouts (FIFO sem `O_NONBLOCK`, contam como detectados), 6 sobreviventes justificados (equivalentes), 0 injustificados**; 1ª execução tinha 59 sobreviventes → `tests/test_securefs_mutation_kills.py` (42 testes). Saída: `rc=0`, `original intacto`. (~4 min; rodar por último e manualmente; reexecutar se o `securefs.py` mudar.)
**T035 — `audit-deps.sh` real com rede** (venv isolado no scratchpad, `pip_audit 2.10.1`): `audit-deps: OK (nenhuma vulnerabilidade conhecida sem excecao valida)` · `EXIT=0`.

## Arquivos Alterados
README.md; docs/adr/001-*.md; memories/architecture.md; scripts/{audit-deps.sh,audit_ignore.py,audit_report.py (novo),check.sh (novo),mutation-securefs.py (novo)}; src/cve_agent/{securefs,config,database,main,runtime,sandbox,setup_wizard}.py, approvals/{server,tokens}.py, diagnostics.py (novo); tests/ (8 arquivos novos: test_securefs_key, test_commit_pair_invariants, test_diagnostics, test_approval_key, test_sandbox_credentials, test_env_roundtrip, test_setup_e2e, test_securefs_mutation_kills; 17 alterados). `pyproject.toml` inalterado.

## Decisões Técnicas e Consolidações Autônomas
- [TL 2026-12-06] G8 usa só primitivas de `securefs` para "criado por mim" (sem depender de atributo novo de `Database`); integração opcional no J2.
- [TL 2026-12-06] `harden_parent=True` é ligado só no J2 (main/runtime/setup), evitando acoplamento G6↔G7 na mesma onda.
- [TL 2026-12-06] Contrato de API do G1 (assinaturas) a registrar aqui em T009.

- **[J1] Contrato de API do `securefs` (registrado pelo G1/T009):**
  - Constantes: `TMP_PREFIX=".cve-agent-tmp-"`, `BAK_PREFIX=".cve-agent-rollback-"` (nome = prefixo + 16 hex; nunca removido por `remove_orphans`), `STATE_FILES=("state.db","state.db-wal","state.db-shm","state.db-journal")`, `MAX_LISTED_BACKUPS=5`. Exceções: `SecureFsError`, `InsecureModeError(SecureFsError)`, `KeyFileError(SecureFsError)` (fatal, mensagem fixa, sem `__context__`).
  - Home/dirs: `home_path()` (vazio/espaços/`\t` ⇒ padrão; HOME indefinido ⇒ `SecureFsError`) · `open_home(path=None,*,create=False,fix_mode=False,warn_once_key=None)->int` · `open_dir_plain(path,*,create=False,home_fd=None,require_owner=False)->int` (nunca chmod) · `open_child_dir(dfd,name,*,create=False,shown=None)->int` · `fstatat_nofollow(dfd,name)`.
  - Estado SQLite ("criado por mim"): `check_state_files(dfd)` (levanta `SecureFsError`) · `precreate_state_file(dfd,name)->(criado_por_mim,(dev,ino))` (`O_EXCL|O_NOFOLLOW|O_NONBLOCK`, 0600) · `remove_if_same(dfd,name,ident)->bool` (para `state.db` remove também `-wal/-shm/-journal`).
  - Chave: `load_or_create_key(dfd,name="approval.key",min_bytes=32)->bytes` · `load_or_create_key_in_home(home=None,...)->bytes` (aviso 1×/processo via `securefs._WARNED`); `tokens.load_or_create_secret(home)` chama este helper.
  - Commit/backup: `create_tmp(dfd,data,prefix=TMP_PREFIX)->str` · `commit_pair(...,*,before_commit=None)` (fase por `fstatat`; indeterminada ⇒ "divergente" com backup preservado) · `rollback_backup_names(dfd,limit=5)->list[str]`.
  - Sandbox: `copy_regular_file(src,dst_dfd,dst_name,max_bytes=1_048_576)->None` (destino 0600 `O_EXCL`).
- **[J1] Decisões do G1:** backup de rollback é hardlink com `BAK_PREFIX` (se `.env` do uid) ou cópia 0600 (dono alheio); `.env` do uid com bits `0o077` recebe `fchmod 0600` no mesmo inode antes do commit; aviso de backups anteriores no início do `commit_pair` (stderr, nomes validados por regex, até 5). Bug real corrigido: caso (d) (interrupção após o 2º `replace`) deixava `.env` novo ausente e config novo.
- **[Join] Correção de registro (2026-12-07):** o bloco acima deveria ter sido gravado no join J1; falhou por âncora inexistente e foi regravado ao detectar o problema no relato do G8. Nenhum grupo usou contrato errado (o G8 usou a assinatura real do código).

## Log
- 2026-12-04 — 📋 PO: (intake) → 🔍 em-refinamento — escopo da onda 2 consolidado (achados Low + OMs da 005 + approval.key), mandato de autonomia registrado.
- 2026-12-04 — 📋 PO: 🔍 em-refinamento → 📐 spec-aprovada — Gate de Completude escrito; premissas [A1..A4] em segurança decididas sob o mandato de autonomia do usuário (política já confirmada; opções recomendadas) e a sinalizar no resumo final. Próximo: 🏛️ Architect (toca § Superfícies Sensíveis → 🔒 Security).
- 2026-12-04 — 🏛️ Architect: Gate de Completude validado (escrito, 5 respostas, premissas com justificativa) — Fast-track NÃO aplicável (segredos/persistência). ADR 001 → rev. 3 (D13 nota; D14–D20); Notas do Architect escritas (desenho I1–I16, grupos em 3 ondas, riscos p/ Security). Decisões [A5..A10] a sinalizar ao usuário. Sem bloqueio. Status inalterado (spec-aprovada); próximo: 🔒 Security (threat modeling) em paralelo ao planejamento do 👑 TL.
- 2026-12-06 — 🏛️ Architect: ADR 001 rev. 3 emendada (E1–E9, SEC-018..039) → Aceito; Notas do Architect atualizadas (tabela de emendas, grupos/ondas: server.py no G6, require_owner/"criado por mim" no G1, test_commit_pair_invariants novo). Premissas [A11..A16] do PO refletidas, não reabertas. Sem bloqueio; Status inalterado; próximo: 👑 TL (planejamento).
- 2026-12-06 — 📋 PO: spec-aprovada → spec-aprovada — threat modeling do Security recebido (SEC-018..039, 0 Critical/High); emendas E1–E9 e premissas [A11..A16] registradas sob o mandato de autonomia; devolvido ao Architect para incorporar as emendas ao ADR (rev. 4/emendas) antes do planejamento do TL.
- 2026-12-06 01:30 — 👑 Tech Lead: spec-aprovada → planejada — Gate escrito, ADR 001 Aceito (rev. 3 emendada) e Notas do Architect (E1–E9) validados, sem inconsistência Architect×Security; checklist T001–T035 (+J1/J2) em 3 ondas (G1∥G2∥G3∥G4∥G5a → G6∥G7∥G8∥G9 → G5b∥G10), rastreabilidade CA-1..17/SEC-018..039, TDD com red comprovado exigido, sem alteração de manifesto prevista.
- 2026-12-07 — Developer: planejada → em-implementacao — branch fix/008-melhorias-pos-verificacao-005 (checkpoint: tag checkpoint/008-pre-w1); onda 1 (G1..G5a) despachada em paralelo.
- 2026-12-07 — Developer: em-implementacao → em-implementacao — join J1 da onda 1 (G1..G5a; T001–T017 [x]); suíte completa 683 passed, cobertura 93%, ruff/format/mypy verdes no repo inteiro; contrato do securefs registrado. Onda 2 (G6..G9) liberada (checkpoint/008-pre-w2).
- 2026-12-07 — Developer: em-implementacao → em-implementacao — join J2 da onda 2 (G6..G9; T018–T030 [x]); 790 passed + 1 falha esperada (guardrail/sandbox → G5b); harden_parent ligado só em main/runtime/setup; 2 testes legados ajustados. Onda 3 (G5b, G10) liberada (checkpoint/008-pre-w3).
- 2026-12-07 — Developer: em-implementacao → em-verificacao — onda 3 e join final concluídos (T032–T035 [x]; T031 não existe por desenho); check.sh verde (841 passed, cobertura 94%), mutação 0 injustificados, audit-deps real EXIT=0. Fan-out de verificação (QA ∥ Security ∥ Review) despachado.
- 2026-12-07 — Tech Lead: em-verificacao → aprovada-para-entrega — join: QA ✅ (It. 1/3, 0 Sev1/2), Security ✅ (It. 2/3, 0 Critical/High), Review ✅ APPROVED (It. 1/3). Delta pós-gates (baixo risco, re-verificado): README F1 corrigido + seção de efeitos visíveis (F5); SEC-040 (`load_or_create_key_in_home` só aplica `fix_mode` ao home exato) + teste novo; `check.sh` 842 passed, mutação 187 (178 mortos, 3 timeouts, 6 justificados, 0 injustificados). D1 do QA = F1 (resolvido). Backlog (não bloqueante): SEC-041/042/043, F2/F3, D2/D3, OM-REV/QA/SEC → P3.
- 2026-12-07 — Ops: aprovada-para-entrega → aprovada-para-entrega — ciclo local fechado: 0.2.4, CHANGELOG, commit f2c8aef (hook semântico ✅; stage sem .env/config/state.db/approval.key). Gate [S] por mandato de autonomia; sem deploy remoto.
- 2026-12-07 — PO: aprovada-para-entrega → entregue — DoD CA-1..CA-17 [x] (qa-report com evidência por CA; CA-6/CA-10 parciais no QA por README:143, corrigido antes do commit). Premissas A1..A16 sinalizadas ao usuário no resumo final.
- 2026-12-07 — Tech Lead: entregue → entregue — compound: nó `home-secure-io` + INDEX + dívida em architecture.md atualizados; task arquivada em docs/done/.
