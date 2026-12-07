# Security Review — Task 008 (modo: threat modeling pré-implementação)

**Auditor:** security-specialist · **Data:** 2026-12-06 · **Iteração:** 1/3
**Escopo:** ADR 001 rev. 3 (D13 nota, D14–D20), `securefs.py`, `setup_wizard.py`, `approvals/tokens.py`, `approvals/server.py`, `config.py`, `database.py`, `main.py`, `runtime.py`, `sandbox.py`, `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, guardrail `tests/test_securefs_guardrail.py` (leitura). Nenhum código de produção, task.md ou ADR foi alterado.
**Superfícies:** segredos/chaves/tokens · persistência (SQLite, arquivos do home, migrations) · entrada→saída (`.env`) · integração de credenciais (sandbox) · dependências.
**Numeração:** continua a da task 005 (`docs/done/005-pendencias-pos-publicacao/security-review.md`, SEC-001..017) → **SEC-018+**.

## Modelo de ameaça
- **Ativos:** `approval.key` (raiz de confiança dos links HMAC aprovar/negar), `.env` (segredos), backup de rollback (cópia dos segredos antigos), `state.db` e satélites, credenciais copiadas para o perfil descartável do sandbox, integridade do gate `audit-deps`.
- **Atacantes:** (A) outro usuário local com home/arquivos frouxos; (B) ferramenta de dotfiles/backup que cria symlinks; (C) falha acidental (Ctrl-C duplo, kill, disco cheio, FS sem `link`); (D) chamador/CI que controla `$PYTHON`/cwd do script; (E) ambiente com volume montado de outro uid (container).
- **Fora de escopo (mantido da 005):** processo malicioso do **mesmo uid** com escrita no home 0700.
- **Resultado:** nenhum Critical/High. As decisões [A1..A10] seguem a política confirmada; os pontos abaixo são requisitos que fecham brechas do **desenho** antes da implementação.

## Sumário
- Critical: 0
- High: 0
- Medium: 10 (SEC-018, 019, 020, 021, 022, 024, 026, 027, 029, 033)
- Low: 11 (SEC-023, 025, 028, 030, 032, 034, 035, 036, 037, 038, 039)

**Recomendação sobre o ADR 001 rev. 3: ACEITAR COM EMENDAS** (E1–E9 abaixo). Sem as emendas há dois defeitos reais de desenho (backup de rollback no caminho de cópia seria apagado pela limpeza de órfãos; `fchmod` do pai de caminho arbitrário em `Database`).

## Respostas aos 9 pontos pedidos
| # | Ponto | Resultado |
|---|---|---|
| 1 | `approval.key` | SEC-018/019/020 (Medium). `tmp+link` correto, mas faltam: sem checagem de `st_nlink` (a janela de 2 links geraria falso fatal), laço de `EEXIST` limitado, hex estrito sem `fromhex`, raise fora do `except`, hint de criação manual quando `link` indisponível. |
| 2 | SQLite | SEC-021/022/023. Recheck dev/ino é eficaz contra troca antes/durante o connect; não é prova contra "troca e destroca" (resíduo do mesmo uid, aceitar). `fchmod` só no home real. |
| 3 | `.env` | SEC-024/025. Derivar a recusa de `splitlines` em **runtime** (não regex fixo), cobrir C0/C1, U+2028/9 e substitutos; validar também valores antigos mesclados. |
| 4 | Rollback | SEC-026/027/028/029. Bug de desenho: fallback de cópia usa `create_tmp` (prefixo de órfão). Fase desconhecida deve ser "divergente". Remoção do `state.db` exige "criado por mim" com `O_EXCL`. |
| 5 | Sandbox | SEC-030. `O_NONBLOCK` na origem (FIFO), limites por arquivo (1 MiB quebraria `.claude.json` real), pai seguido aceito. A5 (pular + aviso) aceito. |
| 6 | Debug | SEC-032. Só classe + `arquivo:linha em função`; caminho relativo ao pacote; nunca `.line`. |
| 7 | audit-deps | SEC-033/034. Fail-open possível (JSON vazio/incompleto, rc 0); `-I -m pip_audit`; `--timeout`; tmp 0700. |
| 8 | Guardrail D11 | SEC-035 (Low). Heurística contornável; é defesa em profundidade, não controle. |
| 9 | config 0600 / instalações existentes | SEC-036/037/038/039 (Low) + compat. |

## Requisitos de Segurança (cada um vira teste)

### [SEC-018] `approval.key`: validação estrita, fatal, sem vazamento — Medium
- **Categoria:** CWE-321/CWE-522, CWE-209 · **ADR:** D15 (emenda E1).
- **Requisito:** leitura via `secure_read(require_owner=True, forbid_mode_bits=0o077, max_bytes=4096)`. Conteúdo aceito: `re.fullmatch(r"[0-9a-fA-F]{64,}\n?")` (par, ≥ 32 bytes; **não** usar `bytes.fromhex`, que aceita espaços). Defeito (symlink, dangling, FIFO, diretório, dono, bits, vazio, curto, não-hex, não-UTF-8, > 4 KiB) → `KeyFileError(SecureFsError)` de mensagem fixa (caminho sanitizado + dica de rotação "remover invalida links pendentes"). A exceção é levantada **fora** de qualquer `except` (sem `__context__`).
- **Testes:** parametrizado por defeito; sentinela no conteúdo ausente de `str`, `repr`, `args`; `__cause__ is None and __context__ is None`; duas chaves que diferem só na posição do caractere inválido geram **mensagens idênticas**; FIFO com timeout de 5 s (não trava; `O_NONBLOCK`); chave antiga de 64 hex sem `\n`, 0600, continua aceita (A4).
- **Opcional (Low):** recusar chave com todos os bytes iguais.

### [SEC-019] Criação sem corrida: `tmp + link` — Medium
- **Categoria:** CWE-362/CWE-367 · **ADR:** D15 (E1).
- **Requisito:** `create_tmp` (0600, `O_EXCL`, fsync) → `os.link(tmp, key, dir_fd, follow_symlinks=False)` → fsync do dir → `unlink(tmp)` **imediatamente** (em `finally`, inclusive `KeyboardInterrupt`). `EEXIST` (inclui symlink dangling) → relê via `secure_read` estrito; no máximo 3 tentativas; vencedor inválido → fatal. **Não** checar `st_nlink` (durante a publicação há 2 links; checar geraria falso fatal). `link` indisponível (EPERM/ENOTSUP/EXDEV) → fatal fixo [A6] **com procedimento manual** na mensagem (`openssl rand -hex 32 > approval.key && chmod 600 approval.key`).
- **Testes:** 16 processos com barreira → todos obtêm a mesma chave, arquivo final único, 0600, sem `.cve-agent-tmp-*` residual; leitor em laço nunca observa arquivo vazio/parcial; dangling symlink → fatal e **alvo não criado**; `os.link` monkeypatchado (EPERM/ENOTSUP/EXDEV) → fatal fixo; `KeyboardInterrupt` entre link e unlink → tmp removido.

### [SEC-020] Home em runtime [A10] e compatibilidade de dono — Medium
- **ADR:** D15 (E1).
- **Requisito:** `open_home(create=True, fix_mode=True)` só para o **home exato** (`securefs.home_path()`), `fchmod 0700` por fd, aviso em stderr uma vez por processo, nunca em ancestrais. Dono ≠ uid → fatal. **Efeito em instalações existentes:** antes, a leitura de chave existente funcionava com home de outro uid (container com volume do root); agora é fatal. Registrar no README/CHANGELOG. O caminho de requisição do `ApprovalServer` não faz `fix_mode` nem imprime aviso.
- **Testes:** home 0755 → 0700 + aviso sem segredo; permissões do pai inalteradas; dono ≠ uid (monkeypatch `geteuid`) → fatal fixo; requisição HTTP não altera modo.

### [SEC-021] `Database`: protocolo por fd antes do `connect` — Medium
- **Categoria:** CWE-59/CWE-367 · **ADR:** D16 (E2).
- **Requisito:** (1) pai conforme SEC-022; (2) `check_state_files` no principal e em `-wal/-shm/-journal` (sem seguir link, inclusive dangling; regular; dono = uid); (3) pré-criar com `O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` 0600 para saber se **foi criado por esta execução**; `EEXIST` → reabrir sem `O_CREAT` (`O_NOFOLLOW|O_NONBLOCK`) e marcar "preexistente"; `fstat` valida `S_ISREG` e uid; `fchmod 0600` por fd (também nos satélites regulares existentes); (4) `connect(os.path.abspath(path))` (mesma string usada no pai); (5) **imediatamente** após o connect e **antes** de `_migrate`, comparar `(st_dev, st_ino)` do nome com o fd; divergência → fechar a conexão e `SecureFsError` fixo; (6) todos os fds e a conexão fechados em **todos** os caminhos de erro. `:memory:` inalterado.
- **Testes:** `state.db` symlink → recusado e **hash do alvo inalterado**; dangling; FIFO (timeout); `-wal` symlink; dono alheio; `sqlite3.connect` monkeypatchado que troca o nome antes de delegar → detectado, nenhum byte escrito no impostor; 1000 falhas seguidas → contagem de `/proc/self/fd` constante; satélite criado após uso com modo 0600.

### [SEC-022] `fchmod` do pai restrito ao home — Medium
- **ADR:** D16 (E2) / A7.
- **Requisito:** `fix_mode` só quando o pai é o home exato. Outro pai: `open_dir_plain` + checagem de dono, **sem** `chmod`. Nunca alterar modo de cwd, `$HOME` ou `/tmp` (hoje `Path.parent.chmod(0o700)` faz isso para qualquer caminho).
- **Testes:** `Database(tmp/outro/state.db)` com pai 0755 permanece 0755; `Database("state.db")` relativo não altera o cwd.

### [SEC-023] `ApprovalServer` fail-closed e resíduo do SQLite — Low
- **ADR:** D16 (E2).
- **Requisito:** `SecureFsError`/`sqlite3.Error` no handler → resposta 500 genérica, sem traceback com dados, sem decisão de aprovação aplicada. Resíduo **aceito e documentado**: troca e destroca do nome entre connect e recheck, hardlink e satélites trocados por atacante do mesmo uid.
- **Testes:** `Database` que levanta → 500 fixo, `decide_approval` não chamado, linha `approvals` inalterada.

### [SEC-024] `.env`: separadores derivados de `splitlines` em runtime — Medium
- **Categoria:** CWE-93/CWE-117 · **ADR:** D17 (E3).
- **Requisito:** a recusa **não** usa lista fixa nem regex apenas: `len(("a"+v+"b").splitlines()) != 1` **ou** `[\x00-\x1f\x7f-\x9f  ]` **ou** substituto isolado (`\ud800-\udfff`) **ou** `'` → `SetupError` fixo sem eco do valor (nunca normalizar). Guarda de ida e volta `_parse_env(render) == merged` mantida.
- **Testes:** varre `0..sys.maxunicode`, deriva o conjunto de `splitlines` e exige recusa de todos; ida e volta parametrizada via `write_env_file` → `secure_read` → `load_env_file`; substituto isolado → `SetupError` (não `UnicodeEncodeError`).

### [SEC-025] Valores antigos mesclados também são validados — Low
- **ADR:** D17 (E3).
- **Requisito:** um `.env` antigo com `K='a\x0bb'` é lido por `_parse_env` como `K` truncado (`'a`). `_merge_env` deve aplicar a mesma validação aos valores **existentes** e, se inválidos, abortar com mensagem fixa **citando só a chave** ("remova/recrie a linha K"), sem reescrever o valor corrompido.
- **Teste:** `.env` com separador Unicode legado → `SetupError` com nome da chave e sem o valor; arquivo intacto.

### [SEC-026] Backup de rollback: prefixo nos **dois** caminhos, modo e dono — Medium
- **ADR:** D18 (E4).
- **Requisito:** `_prepare_rollback` hoje usa `_tmp_name()` (hardlink) e `create_tmp` (fallback de cópia), ambos com `TMP_PREFIX`. Ambos devem usar `BAK_PREFIX=".cve-agent-rollback-"`; `create_tmp` ganha parâmetro de prefixo. O backup deve ter modo 0600 e dono = uid (`fchmod` por fd antes do commit se o `.env` antigo estava frouxo). `remove_orphans` jamais remove `BAK_PREFIX`.
- **Testes:** `os.link` monkeypatchado (EPERM) → backup criado com `BAK_PREFIX`, mtime > 1 h sobrevive a `remove_orphans`; `.env` 0644 → backup sem bits 077; mensagem "divergente" cita nome que casa `^\.cve-agent-rollback-[0-9a-f]{16}$` e nunca conteúdo.

### [SEC-027] Inferência de fase fail-closed — Medium
- **ADR:** D18 (E4).
- **Requisito:** a fase é inferida por `fstatat` de `tmp_env`/`tmp_cfg`; erro ou estado inesperado → caminho **divergente** (backup preservado), nunca "consistente". Rollback de `.env` sem versão anterior só remove o arquivo cuja identidade `(dev, ino)` coincide com a do `tmp_env` publicado (`remove_if_same`). Invariante: o resultado é `(env_antigo, cfg_antigo)`, `(env_novo, cfg_novo)` ou "divergente + backup preservado + mensagem"; nunca `(env_novo, cfg_antigo)` silencioso.
- **Testes:** `KeyboardInterrupt` injetado (a) antes do 1º replace, (b) logo após o retorno do 1º, (c) entre os dois, (d) após o 2º, (e) segunda interrupção durante o rollback; falha de `fstatat` na inferência → divergente; arquivo alheio criado em `.env` durante a janela não é removido.

### [SEC-028] Retenção de segredos antigos [A8] — Low (aceitar com condições)
- **ADR:** D18 (E4).
- **Requisito:** aviso também no **início** do wizard (não só no commit). Nomes vindos de `listdir` só são impressos se casarem a regex acima (nunca texto bruto; Rich `escape`), no máximo 5, com orientação via `quote_path` ("confira e remova; se suspeitar de vazamento, rotacione"). Sem segredos novos não há backup. README documenta a retenção.
- **Teste:** arquivo plantado com nome contendo ANSI/markup não aparece na saída.

### [SEC-029] Remoção do `state.db` só "criado por mim" — Medium
- **ADR:** D18 (E4).
- **Requisito:** "criado por mim" = pré-criação com `O_EXCL` bem-sucedida (SEC-021). Remoção apenas se `(dev, ino)` coincide; satélites só se `S_ISREG` por `lstat` e somente quando o principal foi removido; symlink satélite é desvinculado como link (nunca o alvo). `state.db` preexistente nunca é tocado, nem em `BaseException`.
- **Testes:** preexistente sobrevive; arquivo trocado (outro inode) sobrevive; criação concorrente (EEXIST) não é removida; `listdir(home)` volta ao estado anterior.

### [SEC-030] Cópia de credenciais do sandbox — Low
- **ADR:** D20 (E6).
- **Requisito:** origem aberta com `O_NOFOLLOW|O_NONBLOCK` (sem `O_NONBLOCK` um FIFO trava o daemon); `fstat` no mesmo fd (`S_ISREG`, dono = uid); limites **por arquivo** (`.credentials.json` ≤ 1 MiB; `.claude.json` ≥ 16 MiB, pois cresce com o histórico — 1 MiB geraria falha silenciosa de login); destino `O_CREAT|O_EXCL|O_NOFOLLOW` 0600 + `fchmod` (independe da umask); parcial removido em falha; pai seguido (aceito, D1). Recusa → pular a cópia com `log.warning` fixo que **nomeia qual arquivo** (caminho sanitizado), sem conteúdo [A5 aceito].
- **Testes:** symlink final → não copiado, alvo não lido; FIFO com timeout; dir; dono alheio; acima do limite; pai symlink → copia; modo 0600 com `umask 0`; sem `shutil`/`os.chmod` por caminho em `sandbox.py`.

### [SEC-032] `CVE_AGENT_DEBUG` / `diagnostics.safe_trace` — Low
- **ADR:** D19 (E5).
- **Requisito:** ativo só com valor exato `"1"`. Saída = nome da classe + `arquivo:linha em função` por frame, **sem** `.line`, mensagem, `args`, `__notes__`, `OSError.filename/strerror`, locals ou encadeamento; `arquivo` relativo ao pacote (ou basename), para não expor o nome de usuário. A string é montada dentro do `except`, passa por `_redact`, e é emitida fora (sem `__context__`). Sem a flag, saída byte a byte igual à atual.
- **Testes:** sentinela em mensagem, `args`, local, `__cause__`, `__notes__`, `OSError.filename`; valores `"true"`, `"0"`, `"11"`, `" 1"` → desligado; `raised.__context__ is None`.
- **Observação (fora de escopo):** exceções não tratadas fora do wizard (ex.: `httpx` com URL contendo token do Telegram) imprimem `str(exc)` sem redação — sugerido como OM-SEC-8.

### [SEC-033] `audit-deps.sh` fail-closed por JSON — Medium
- **Categoria:** CWE-754, A06/A08 · **ADR:** D13 nota (E7).
- **Requisito:** exit 1 se qualquer `dependencies[].vulns` não vazio (mesmo com rc 0). Exit 0 **somente** se rc 0 **e** JSON válido **e** `dependencies` não vazio **e** todo pin do requirements aparece no JSON (nome normalizado) **e** nenhum `skip_reason` **e** todo item tem `vulns` lista. JSON ausente, malformado, `NaN`, > 5 MiB, ou rc ≠ 0 sem vulns → exit 4. `--timeout` explícito; cache descartável; exit 2/3 preservados.
- **Testes (shim, offline):** matriz 0/1/2/3/4; rc 0 + `dependencies: []` → 4; pin ausente → 4; `skip_reason` → 4; JSON truncado → 4; rc 1 sem vulns → 4; vulns com rc 0 → 1.

### [SEC-034] Endurecimento do script — Low
- **ADR:** D13 nota (E7).
- **Requisito:** `"$PY" -I -m pip_audit` (`-I` ignora `PYTHONPATH` e o cwd; evita `pip_audit.py` plantado); `command -v "$PY"` senão exit 3; sem `eval`; pins validados por `^[A-Za-z0-9._-]+==[A-Za-z0-9._!+-]+$`; `mktemp -d` 0700 com `trap` `rm -rf` (JSON e cache dentro); `audit_ignore.py` com `re.ASCII`, `fullmatch` e teto de expiração (≤ 180 dias à frente).
- **Testes:** dígitos Unicode no ID/data → exit 2; expiração distante → exit 2; `PYTHON` inexistente → 3; `pip_audit.py` plantado no cwd não é executado.

### [SEC-035] Guardrail D11 contornável — Low
- **ADR:** D14 (E8).
- **Requisito:** documentar como **defesa em profundidade**, não controle. Cobrir: `open` builtin, `io.open`, `os.fdopen`, `shutil.{copy*,move,rmtree}`, `tempfile.*`, `sqlite3.connect`, aliases de import (`import os as o`, `from os import open as x`, `Path as P`), `getattr(os, "...")`. Varrer **todos** os `.py` de `src`, exigindo classificação. Allowlist com contagem por entrada e comparação por `ast.unparse` da chamada (não linha crua); entrada obsoleta falha; `KNOWN_DEBT == ()`.
- **Testes:** um caso sintético por violação acima e por contorno.

### [SEC-036] `config.load_raw`: erro YAML sem trecho do arquivo — Low
- **ADR:** D14.
- **Requisito:** `YAMLError` vira mensagem fixa com linha/coluna (`problem_mark`), sem o trecho do arquivo (o texto do PyYAML inclui a linha, que pode ter segredo literal). Symlink em `config.yaml` → erro fixo com dica "use o caminho real".
- **Teste:** YAML inválido contendo sentinela → ausente da mensagem.

### [SEC-037] `CVE_AGENT_HOME` — Low
- **ADR:** D14 (E9).
- **Requisito:** `.strip()` só para decidir "vazio"; o valor usado não é alterado. `config.home_dir()` delega a `securefs.home_path()`; relativo → `abspath`.
- **Testes:** `""`, `"   "`, `"\t"` → padrão; `"/tmp/x"` → `/tmp/x`; `HOME` indefinido → erro fixo, não traceback.

### [SEC-038] Saída de erro com marcação Rich — Low
- **Requisito:** `main._fail` aplica `rich.markup.escape` (a mensagem inclui caminho sanitizado; `[/x]` causa `MarkupError`). `main` captura `SecureFsError` em **todos** os pontos que chamam `build_runtime`, `load_raw` e `Database`; `build_runtime` libera `http` em qualquer exceção.
- **Teste:** `CVE_AGENT_HOME` com `[bold]`/`[/x]` → mensagem de erro limpa, exit 1, sem traceback.

### [SEC-039] `init`/`add-repo` e compat de `config.yaml` 0600 [A9] — Low
- **ADR:** D14.
- **Requisito:** `write_atomic` substitui o arquivo (um symlink de dotfiles vira arquivo regular; antes seguia o link) — recusar symlink existente com mensagem fixa em vez de substituir silenciosamente; `open_dir_plain(create=True)` cria só os ancestrais ausentes com 0700; README/CHANGELOG avisam sobre 0600 (outro uid/serviço sem leitura).
- **Testes:** `config.yaml` symlink → `init --force` recusa e o alvo não muda; novo config 0600 com `umask 0`.

## Emendas exigidas ao ADR 001 rev. 3 (para o Architect)
- **E1 (D15):** (a) sem checagem de `st_nlink`; (b) laço de `EEXIST` ≤ 3; (c) hex por `fullmatch` (sem `fromhex`), `\n` final opcional, raise fora de `except`; (d) unlink imediato do tmp; (e) mensagem de `link` indisponível traz o procedimento manual; (f) `fix_mode` só no home exato, aviso uma vez, ausente no caminho de requisição; (g) nota de compat (home de outro uid passa a ser fatal); (h) `ApprovalServer` fail-closed (500 genérico).
- **E2 (D16):** (a) pré-criação com `O_EXCL` e reabertura `O_NOFOLLOW|O_NONBLOCK` para saber "criado por mim"; (b) `fix_mode`/`fchmod` do pai só no home exato (A7 reduzido); (c) satélites regulares recebem `fchmod 0600` por fd; (d) `connect(abspath)`; (e) recheck antes de `_migrate`; (f) fds e conexão fechados em todos os caminhos; (g) resíduo ampliado: troca e destroca, hardlink.
- **E3 (D17):** recusa derivada de `splitlines` em runtime + C0/C1 + U+2028/9 + substitutos; valores antigos mesclados também validados (erro com nome da chave).
- **E4 (D18):** `BAK_PREFIX` nos dois caminhos (hardlink e cópia; `create_tmp` com prefixo); backup 0600 e dono = uid; fase desconhecida = divergente; rollback sem `.env` anterior usa identidade; aviso no início do wizard com nomes validados por regex; `remove_if_same` com "criado por mim".
- **E5 (D19):** caminho relativo ao pacote/basename, nunca `.line`, passa por `_redact`.
- **E6 (D20):** `O_NONBLOCK` na origem; limites por arquivo (≥ 16 MiB para `.claude.json`); aviso nomeia o arquivo pulado.
- **E7 (D13 nota):** `-I -m pip_audit`, `--timeout`, `mktemp -d`, regras de exit 0 (deps não vazio, todos os pins presentes, sem `skip_reason`), pins validados, teto de 180 dias nas exceções.
- **E8 (D14):** guardrail declarado defesa em profundidade; cobertura ampliada (SEC-035).
- **E9 (D14):** `home_path()` usa `.strip()` apenas para o teste de vazio.

## Decisões fora da política já confirmada (sinalizar ao usuário)
1. **A10** (`fchmod` do home em runtime): aceito com limites (SEC-020); a política confirmada não o cobre explicitamente.
2. **Compat de dono no home** (volume de container com outro uid agora é fatal ao ler a chave): consequência de A1/A10.
3. **Recusa de C0/C1/U+2028/U+2029/substitutos no `.env`**: extensão conservadora de A2 (separadores).
4. **Teto de 180 dias** nas exceções do `.pip-audit-ignore`: regra nova.
5. **Limites por arquivo no sandbox** (`.claude.json` ≥ 16 MiB): decisão operacional nova.
6. **Recusa de `config.yaml` symlink em `init --force`/runtime** (dotfiles): alinhada à política, mas muda comportamento atual.

## Aceites de Risco
Nenhum. (Sem Critical/High.)

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-SEC-7]** Teste de propriedade de `splitlines` e de recusa de separadores já previsto; estender a um **teste de invariantes de rollback** que injeta `KeyboardInterrupt` em cada `os.replace`/`fstatat` do `commit_pair` e verifica o invariante de SEC-027. → **Guardrail sugerido:** `tests/test_commit_pair_invariants.py` parametrizado, rodando na suíte offline · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-SEC-8]** Redação global de exceções não tratadas na CLI (`sys.excepthook` que aplica `redact.set_secrets` antes de imprimir; tokens em URLs de `httpx`). → **Guardrail sugerido:** `sys.excepthook` + teste com sentinela em URL · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-SEC-9]** `.claude.json` copiado para o perfil do sandbox contém configuração de MCP com possíveis segredos, visível ao agente. → **Guardrail sugerido:** copiar só as chaves necessárias à autenticação (allowlist) e teste de sentinela em `mcpServers.env` · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-SEC-10]** Execuções concorrentes de `setup` não têm lock (o rollback de A pode sobrescrever o `.env` de B). → **Guardrail sugerido:** `flock` no fd do home durante `commit_pair` · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente

## Decisão de Liberação
- [x] **Threat modeling concluído:** liberado para o planejamento do Tech Lead e para a implementação **condicionado** à incorporação das emendas E1–E9 ao ADR 001 rev. 3 e aos requisitos SEC-018..039 como critérios de aceite (viram testes).
- [ ] Bloqueado
- Pendência para a verificação pós-implementação: Security re-audita o delta (`securefs.py`, `database.py`, `tokens.py`, `sandbox.py`, `audit-deps.sh`, `setup_wizard.py`) contra SEC-018..039.

---

## Re-auditoria de implementação (Iteração 2/3)

**Auditor:** security-specialist · **Data:** 2026-12-07 · **Iteração:** 2/3 · **Modo:** re-auditoria do código real (working tree não commitado contra `main`)
**Escopo lido:** `securefs.py`, `approvals/tokens.py`, `approvals/server.py`, `runtime.py`, `main.py`, `config.py`, `database.py`, `setup_wizard.py`, `sandbox.py`, `diagnostics.py`, `scripts/audit-deps.sh`, `scripts/audit_ignore.py`, `scripts/audit_report.py`, `scripts/check.sh`, `tests/test_securefs_guardrail.py`. Nenhum código, task.md ou ADR foi alterado.
**Experimentos:** scripts em `/tmp/claude-1000/s/600004058459/scratchpad/exp/` (diretórios temporários; nada no repo). `pytest -q` completo: **841 passed**. Nota de transparência: um experimento de CLI com `env -u HOME` resolveu o home real via `pwd` e **leu** `~/.cve-agent/config.yaml` (somente leitura; `status` abortou por variável ausente antes de tocar o banco; modos e mtimes do home real conferidos depois: inalterados).

### Sumário da iteração 2
- Critical: 0 · High: 0
- Medium: 0 (todos os 10 Medium do threat modeling mitigados e quebrados em vão)
- Low (novos): 4 (SEC-040..043) · Info: 2
- Regressão de SEC-001..017: nenhuma (suíte 841 verde; checagens de symlink/dono/FIFO/modo da 005 intactas e ampliadas).

### Veredito por requisito (SEC-018..039)
| SEC | Sev. | Veredito | Evidência (código + experimento) |
|---|---|---|---|
| 018 chave estrita | M | ✅ | `securefs.py:604-623` (`secure_read` 0o077/4096 + `fullmatch` hex, sem `fromhex` no parse; `raise` fora de `except`). Experimento: curta, não-hex, espaço, CRLF, ímpar, vazia, 0644, 5 KB, sentinela, symlink, dangling, **FIFO (0,0 s)**, diretório, dono alheio (monkeypatch uid) → mesma `KeyFileError` fixa, `__context__ is None and __cause__ is None`; 64 hex sem `\n` e com `\n` aceitos (A4). |
| 019 `tmp+link` | M | ✅ | `securefs.py:626-676`. 24 processos concorrentes → **1 chave distinta**, só `approval.key` (0600, `st_nlink=1`), sem `.cve-agent-tmp-*`; dangling → fatal e **alvo não criado**; `os.link`=EPERM → fatal com procedimento manual e sem resíduo; EIO → fatal fixo; `KeyboardInterrupt` após o link → tmp já removido (`finally`). Sem checagem de `st_nlink` (correto). |
| 020 home runtime [A10/A11/A12] | M | ✅ (ver SEC-040) | `securefs.py:173-205,679-694`. Home 0755 → 0700 por `fchmod(fd)` + aviso 1x; ancestrais ausentes nascem 0700 (`0o700,0o700,0o700`); dono ≠ uid → fatal fixo. Requisição HTTP não usa `fix_mode` (`server.py` abre `Database` sem `harden_parent`; modo 0755 do pai intacto). |
| 021 Database por fd | M | ✅ (resíduo D16 aceito) | `database.py:119-144`. symlink/dangling/FIFO em `state.db` e satélites (`-wal`, `-shm`) → recusados, **hash do alvo inalterado**, alvo dangling não criado; satélites 0644 → 0600; 300 falhas → **delta de fds = 0**; `sqlite3.connect` trocando o nome antes do connect → "substituído durante a abertura", **impostor com 0 bytes** (nenhuma escrita antes do recheck, que ocorre antes de `_migrate`). Resíduo: "troca-e-destroca" (swap-restore) não é detectável por dev/ino — fica como `OperationalError` no meu teste, mesma uid, aceito em D16/SEC-023. |
| 022 `fchmod` do pai | M | ✅ | `database.py:123-126`: `fix_mode` só se `parent == str(home_path())`. `Database(outro/state.db)`, `Database("state2.db")` relativo e `harden_parent=True` com pai ≠ home: modo do pai/cwd **permaneceu 0755**; home exato 0755 → 0700. |
| 023 server fail-closed | L | ✅ | `server.py:40-49`. state.db trocado por symlink / FIFO em `-wal` → GET/POST **500 fixo**, `decide_approval` não executado, vítima intacta. `OSError` genérico fora de `SecureFsError/sqlite3.Error` cairia no `handle_error` do stdlib (stderr sem token no path; Info). |
| 024 `.env` separadores | M | ✅ | `setup_wizard.py:68-71,122-131`. Varredura 0..0x10FFFF: separadores de `splitlines` = {0a,0b,0c,0d,1c,1d,1e,85,2028,2029}, **todos recusados**; 0 falhas de ida e volta entre os valores aceitos; substituto isolado → `SetupError` (não `UnicodeEncodeError`); espaço/`　`/`\xa0`/`=`/`#`/`"` fazem ida e volta. Leitor (`load_env_file`) e escritor compartilham `_parse_env`. |
| 025 valores antigos | L | ✅ (⚠️ cosmético) | `setup_wizard.py:156-158`. `.env` legado com `\x0b` ou U+2028 → `SetupError` citando só a chave, arquivo **intacto**. Falta a dica "remova/recrie a linha K" prevista (Info, SEC-043). |
| 026 backup prefixo/modo | M | ✅ | `securefs.py:722-774`. `os.link`=EPERM → backup `.cve-agent-rollback-<16hex>`, 0600, sobrevive a `remove_orphans` com mtime antigo; `.env` 0644 → backup via hardlink 0600 e `.env` apertado para 0600. |
| 027 fase fail-closed | M | ✅ | `securefs.py:828-864`. Injeção de `KeyboardInterrupt` (a) antes do 1º replace, (b) após o 1º, (c) antes do 2º, (d) após o 2º, (e) duplo: (a)(b)(c) → `(env antigo, cfg antigo)`; (d) → `(novo, novo)`; (e) → "divergente" com backup preservado e nome validado; `fstatat` falhando na inferência → divergente; `.env` alheio criado na janela (sem versão anterior) → **não removido**, divergente. Nunca `(novo, antigo)` silencioso. |
| 028 retenção [A8] | L | ✅ | `securefs.py:697-719`, `setup_wizard.py:318-326`. Só nomes que casam a regex; `escape(quote_path(...))`; máx. 5; aviso no início do wizard e no `commit_pair`; README `:46-47`. |
| 029 remoção "criado por mim" | M | ✅ | `securefs.py:452-516`, `setup_wizard.py:835-873`. `state.db` preexistente nunca é removido; remoção só com `(dev,ino)` idêntico e satélites só depois do principal (symlink satélite desvinculado como link). |
| 030 cópia sandbox | L | ✅ | `securefs.py:519-590`, `sandbox.py:20-21,86-101`. Experimento com `umask 0`: cópias 0600; symlink final, FIFO (0,0 s), diretório, dono alheio, > 1 MiB (cred) e > 16 MiB (`.claude.json`; 5 MiB aceito) → pulados com `log.warning` que nomeia só a constante `.credentials.json`/`.claude.json`; pai symlink → copia. Sem `shutil`/`chmod` por caminho. Ambiente: `safe_env` (allowlist) continua sem `GITHUB_TOKEN`; só `worktree._GIT_ENV_EXTRA` o repassa ao `git`, fora do sandbox do agente — inalterado. |
| 032 `CVE_AGENT_DEBUG` | L | ✅ | `diagnostics.py:18-37`, `setup_wizard.py:659-663`. Sentinela em mensagem, `args`, nota, local, `OSError.filename` → ausente; saída = classe + `basename|cve_agent/..:linha em função`; caminhos fora do pacote só basename (sem usuário); `"true"/"0"/"11"/" 1"/"1\n"` → desligado; `__context__ is None` após o raise. **Ainda vaza (aceitável):** nome da classe, basename/linha/função. |
| 033 audit-deps JSON | M | ✅ | `audit_report.py:75-114`. Matriz com shim offline: ok→0; vulns rc0→1; vulns rc1→1; `dependencies:[]`→4; JSON truncado→4; `NaN`→4; rc1 sem vulns→4; `skip_reason`/`vulns` ausente ou `null`→4; arquivo ausente→4; pin faltando→4; `PYTHON` inexistente→3. Fail-open fechado. |
| 034 endurecimento do script | L | ✅ | `audit-deps.sh:13-52`. `-I` em todas as chamadas (pip_audit.py plantado no cwd **não executou**), `command -v`, sem `eval`, `mktemp -d` + `trap`, `--timeout`, pins por regex ASCII; `audit_ignore.py`: dígitos Unicode → 2, expiração > 180 dias → 2. |
| 035 guardrail | L | ✅ | `test_securefs_guardrail.py:53-103`. Confirmei a entrada `database._harden_satellites`: o `os.open(n, ... dir_fd=dfd)` é **relativo a fd já validado** (`n` vem de `_names(name)[1:]`, `name` = basename de `os.path.split`; `O_NOFOLLOW`+`fstat`+`fchmod` por fd) — aceitação correta; comparação por `ast.unparse`, teto 6 atingido (6/6), `KNOWN_DEBT == ()`. Contornos reproduzidos (detector é defesa em profundidade, declarado): `self.p.rename`, `cfg.path.open`, receptor não anotado, `Path` de outro módulo, `__import__`, `importlib`, `getattr(os, n)`, `builtins.open`, `functools.partial(os.open)`, alias por atribuição, `subprocess cp`. |
| 036 YAML sem trecho | L | ✅ | `config.py:196-209`. Arquivo com sentinela → só "linha 2, coluna 6". |
| 037 `CVE_AGENT_HOME` | L | ✅ | `securefs.py:81-93`. `""`/`"   "` → padrão; valor não branco usado sem `strip`; `HOME` indefinido → erro fixo. |
| 038 markup/erros | L | ✅ | `main.py:58-61,64-74`, `runtime.py:111-116`. Caminho com `[/x]` → erro limpo, rc 1, sem `MarkupError`; `http` fechado em qualquer exceção. |
| 039 config symlink/0600 | L | ✅ | `main.py:77-86,98-119`. `init --force` com `config.yaml` symlink → recusa, **alvo inalterado**; `status` idem; `umask 0`: home 700, config e state.db 600; home 755 → 700 + aviso. |

### Premissas [A11..A16]
- **A11** (`fchmod` só no home exato): ✅ no caminho de `Database` (guarda explícita) · ⚠️ `load_or_create_key_in_home(home)` não compara com `home_path()` → SEC-040 (Low; sem chamador exposto hoje).
- **A12** home de outro uid fatal: ✅ (chave e `Database`).
- **A13** `.env` Unicode/mesclado: ✅ · **A14** teto 180 dias: ✅ · **A15** limites do sandbox: ✅ · **A16** `config.yaml` symlink recusado: ✅ (`init --force`, `add-repo`, `load_raw`).

### Achados novos
- **[SEC-040] Guarda de "home exato" ausente em `load_or_create_key_in_home` — Low.** (CWE-732) `securefs.py:679-694` chama `open_home(home, create=True, fix_mode=True)` para **qualquer** caminho recebido; `tokens.load_or_create_secret(Path)` é API pública. Reproduzido: `load_or_create_secret(dir_0755)` com `CVE_AGENT_HOME` apontando para outro lugar → dir passou a 0700. Único chamador real (`runtime.py:90`) passa `home_dir()`, então não há vetor prático (e se o usuário apontar `CVE_AGENT_HOME` para `$HOME`, ele mesmo escolheu). Mitigação: `fix_mode = os.path.abspath(home) == str(home_path())` (como já faz `database.py:123`) + teste. Não bloqueia.
- **[SEC-041] Mensagem "divergente" pode citar backup já consumido — Low.** `securefs.py:845-860`: `KeyboardInterrupt` entre `os.replace(bak, env_name)` e `bak = None` produz "divergente" citando um backup que já voltou a ser o `.env` (fail-safe: estado real é consistente). Também: um 2º `KeyboardInterrupt` durante o rollback é convertido em `SecureFsError` (exit ≠ 130). Higiene, sem vazamento.
- **[SEC-042] `_copy_backup` sem teto de leitura — Low.** `securefs.py:722-731` lê o `.env` inteiro em memória; na prática limitado porque `_merge_env` já leu com 64 KiB antes do commit (TOCTOU estreito, mesmo uid). Sugestão: `os.read` limitado a 65536+1 e erro fixo.
- **[SEC-043] Higiene/documentação — Info.** (a) Mensagem de valor legado inválido não traz o remédio "remova/recrie a linha K" (SEC-025). (b) `audit-deps.sh`/`check.sh` confiam em `$PYTHON` do chamador (fronteira de confiança aceita: quem controla o interpretador controla o gate; `-I` só protege contra cwd/`PYTHONPATH`). (c) `OSError` não-`SecureFsError` no handler HTTP vai ao `handle_error` do stdlib (stderr, sem token).

### Aceites de Risco
Nenhum. Sem Critical/High. Os resíduos de D16/SEC-023 (troca-e-destroca do nome, hardlink, satélites trocados por atacante do **mesmo uid**) seguem como risco aceito do modelo de ameaça (fora de escopo: processo do mesmo uid com escrita no home 0700), sem necessidade de registro em `task.md § Riscos Aceitos` por serem Low/fora de escopo.

### Oportunidades de Melhoria (Insumo Compound)
- **[OM-SEC-11]** Guarda determinística de "home exato" também em `load_or_create_key_in_home` (SEC-040) e teto de leitura em `_copy_backup` (SEC-042). → **Guardrail sugerido:** teste parametrizado `test_fix_mode_apenas_home_exato` cobrindo `tokens.load_or_create_secret(outro_dir)` e `_copy_backup` com arquivo > 64 KiB · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- **[OM-SEC-12]** Promover os experimentos desta auditoria (24 processos na chave; matriz do `audit-deps` com shim; varredura de `splitlines`) a testes de regressão se ainda não existirem em `tests/test_approval_key.py`, `tests/test_audit_deps.py`, `tests/test_env_roundtrip.py` (o `test_commit_pair_invariants.py` já cobre OM-SEC-7). → **Guardrail sugerido:** rodar na suíte offline · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [ ] Pendente
- OM-SEC-8/9/10 (threat modeling) permanecem pendentes de decisão do usuário.

### Decisão de Liberação (Iteração 2/3)
- [x] **LIBERADO** — 0 Critical, 0 High; SEC-018..039 verificados no código real e sem brecha explorável; SEC-001..017 sem regressão; SEC-040..043 (Low/Info) viram tasks P3 via Tech Lead (não bloqueiam o release).
- [ ] Bloqueado
- Decisões que dependem do usuário: nenhuma bloqueante. Aprovar/rejeitar OM-SEC-8..12 (insumo do compound).
