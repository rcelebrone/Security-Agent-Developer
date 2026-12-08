# Security Review — Task 009 (fan-out de verificação)

**Auditor:** security-specialist · **Data:** 2026-12-08 · **Iteração:** 1/3
**Escopo:** diff não commitado da branch `chore/009-fechar-pendencias` (`securefs.py`, `database.py`, `config.py`, `setup_wizard.py`, `diagnostics.py`, `main.py`, `scripts/check.sh`, `scripts/smoke-install.sh`, README, ADR 001 E10), mais a decisão [A1] (P14). Nenhum código, task.md ou git foi alterado.
**Superfícies:** segredos/chaves (`approval.key`, `.env`) · persistência (`state.db`, home) · entrada→saída (diagnóstico/stderr) · credenciais do sandbox · scripts de tooling.
**Numeração:** continua a da 008 (SEC-018..043) → **SEC-044+**.

## Veredito: ✅ LIBERADO (0 Critical · 0 High · 0 Medium · 3 Low · 2 Info)
Nenhum caminho que antes recusava passou a aceitar. Os experimentos reais não quebraram nenhum controle. Os achados são higiene/hardening, sem vetor prático.

## Experimentos realizados
Todos com `CVE_AGENT_HOME` e dirs temporários em `/tmp/claude-1000/s/600004058459/scratchpad`. O home real não foi tocado.

| Foco | Experimento | Resultado |
|---|---|---|
| flock / DoS | Processo externo segura `flock(LOCK_EX)` no home; `commit_pair` no processo auditado | Falha imediata (0,0 s, não bloqueia) com mensagem fixa; nenhum arquivo criado ou órfão. |
| flock / liberação | 200 `commit_pair` seguidos e um com `before_commit` que levanta | Delta de fds = 0; lock liberado em sucesso e em erro (um segundo fd obtém `LOCK_EX\|LOCK_NB`). |
| flock / herança | `os.get_inheritable(dfd)` | `False`: filho não herda o lock, então não há "lock preso" por fork. |
| flock / fallback | `flock` forçado a levantar `ENOTSUP` | Aviso e segue sem lock. `EBADF` (fora da lista) falha fechado com mensagem fixa (nome do errno apenas). |
| excepthook / registrado | Segredo registrado em `set_secrets`, exceção encadeada | Segredo vira `***` na mensagem e na cadeia (`__cause__`). Linhas de código aparecem; valores locais, não. |
| excepthook / falha | `redact` levantando com o segredo na mensagem; `__str__` que levanta | O hook imprime só `Classe: erro não detalhado`. O segredo não vaza e o hook padrão não é invocado. |
| Tipos de erro | `secure_read`, `precreate_state_file`, `check_state_files` (principal e `-wal/-shm/-journal`, nome customizado) × symlink, dangling, FIFO, diretório | Todos recusados, com `SymlinkRefusedError` ou `NotRegularError` (subclasses de `SecureFsError`). Nenhum `except` novo aceita o que antes recusava. `grep` em `src/`: o único consumidor do tipo é `config.load_raw`, e ele continua recusando. |
| `_copy_backup` | `.env` de 70000 B e de exatamente 65536 B | 70000: `SecureFsError` fixa, nenhum backup residual. 65536: aceito (limite inclusivo, coerente com `DEFAULT_MAX_BYTES`). |
| `approval.key` | crlf, espaço final, não-hex, curta, vazia, modo 0644 (válida e inválida), 5000 B, não-UTF-8, com sentinela | Defeito de conteúdo: mensagem com "motivo: formato". Modo/dono/tipo/tamanho/encoding: mensagem anterior. Sentinela ausente de `str`/`repr`/`args`; `__context__` é `None`. |
| `.env` legado | `K='a\x0bX'`, valor vazio, `\x85`, nome de chave com ESC | Mensagem cita só a chave e não ecoa valor. As chaves casam `^[A-Z][A-Z0-9_]*$`, então não há injeção de controle na mensagem. |
| smoke-install | Execução real com `HOME`/`TMPDIR` em scratch | `smoke-install: OK`. O `trap` limpou o tmp e `~/.cve-agent` não foi tocado. |
| hash de mutação | `scripts/.securefs.sha256` × `sha256sum securefs.py` | Idênticos (a mutação está em dia). |

## Respostas por foco
1. **flock (`_flock_home`)** — adequado.
   - **DoS por lock preso:** `LOCK_NB` falha rápido, sem espera. O kernel libera o lock em crash. O fd é `CLOEXEC` (não herdado). Só quem abre o home 0700 do mesmo uid disputa o lock, e esse atacante está fora do escopo (mesmo uid), como já mantido desde a 005.
   - **Liberação:** `finally` com `LOCK_UN`, `OSError` engolido de propósito. Medido: 0 fd vazados.
   - **Fallback sem lock:** `ENOSYS/ENOTSUP/EOPNOTSUPP/EINVAL` avisam e seguem. Nesse caso a corrida entre setups volta a existir, o que é o resíduo aceito em [A4]. Ver SEC-046.
   - **Efeito colateral positivo:** `remove_orphans` passou a rodar sob o lock. Antes, um segundo setup podia apagar o tmp do primeiro.
2. **`sys.excepthook`** — melhora líquida; limitações em SEC-044.
3. **Exceções tipadas** — aprovado. São subclasses de `SecureFsError`, então todo `except SecureFsError` continua valendo. A decisão por tipo em `config.py` mantém a recusa. O `NotRegularError` de `check_state_files` cobre o mesmo conjunto de antes.
4. **Teto de 64 KiB em `_copy_backup`** — aprovado. A leitura é limitada por `DEFAULT_MAX_BYTES + 1 - len`, então não há alocação ilimitada. Fecha o OM-SEC-11 (leitura ilimitada de `.env` alheio). O `del content` não zera a memória (Info, aceitável).
5. **Mensagem do `approval.key` (2 classes)** — **sem oráculo explorável**. A dica "formato" só é emitida depois de `secure_read` passar nos checks de dono, modo (0600) e tipo. Quem a vê já consegue ler o arquivo. Um arquivo ilegível ao atacante (modo/dono/tipo) devolve sempre a mensagem genérica, idêntica para chave válida e inválida (verificado com 0644 válida × 0644 inválida). O vazamento é de 1 bit ("hex puro ou não") e não revela posição, tamanho nem conteúdo.
6. **Backup só citado se existe (`_existing`)** — correto. Falha de inspeção cita o backup mesmo assim, que é o lado seguro (preserva a pista de recuperação).
7. **`database` com `securefs.check_state_files`** — equivalente: `_SATELLITE_SUFFIXES` é igual a `_SAT`, e o nome default usa `STATE_FILES`. `-wal` como symlink com nome customizado foi recusado (experimento).
8. **Dica de valor legado no `.env`** — aprovada (ver tabela). Cita só a chave, e o arquivo não é reescrito.
9. **`scripts/smoke-install.sh`** — sem injeção. `$root`, `$tmp` e `--repo` estão entre aspas; `set -euo pipefail`. `mktemp -d` com `trap` de limpeza (o `rm -rf` só atinge o `$tmp` criado pelo script). `CVE_AGENT_HOME` é exportado só para o subprocesso e o home real não é tocado. Ver SEC-047.
10. **[A1] `.claude.json` copiado integralmente** — rejeição **aceitável**; ver SEC-045.

## Achados

### [SEC-044] excepthook: a redação depende de segredo registrado ou padrão conhecido — Low
- **CWE-532 / CWE-209.**
- O `Redactor` só mascara segredos passados a `set_secrets` (feito em `runtime`, depois de carregar a config) e os padrões fixos (ghp_, sk-, bearer, `user:pass@`...). Reproduzido: `https://api.x/y?token=hunter2-PLAIN-secret-xyz` sem registro **não** é redigido. Uma falha anterior ao registro (por exemplo em `load_env_file` ou no `setup`) só conta com os padrões.
- `threading.excepthook` não está instalado: uma exceção em thread (`ApprovalServer`, `runtime`) usa o hook padrão, sem redação.
- O hook só é instalado no callback do Typer. Exceções anteriores a ele (parse de CLI, import) não passam por ele.
- É melhor que antes (o hook padrão nunca redigia), então não há regressão. Sem vetor prático: o stderr é do próprio usuário.
- **Recomendação (P3):** instalar também `threading.excepthook`, e adicionar o padrão `(?i)(token|key|secret|password)=[^&\s]+` ao `redact`.

### [SEC-045] [A1] `.claude.json` integral no perfil descartável: risco residual baixo; o texto do README induz a erro — Low
- **CWE-200.**
- **Rejeição aceita.** O fator que reduz o risco é que `cli_runner.py` invoca o `claude` com `--strict-mcp-config` (sem `--mcp-config`) e `--disallowedTools WebFetch WebSearch`. Com isso o `claude` **não carrega** os `mcpServers` do `.claude.json` copiado, então os MCPs do usuário não são executados no sandbox.
- **Resíduo real:** os segredos em repouso no arquivo (env/headers de MCP, `oauthAccount`, histórico e caminhos de projetos) ficam legíveis a comandos permitidos dentro do sandbox (`CLAUDE_JSON_MAX_BYTES` 16 MiB). Isso é o mesmo modelo de confiança já documentado para `.credentials.json`. Um agente induzido por prompt injection precisaria de um canal de saída, e a rede do web está bloqueada. Sem vetor prático hoje, mas a exposição é maior que a mínima.
- **Texto do README ("revise seus MCPs"):** sugere que os MCPs são executados, o que não ocorre por causa do `--strict-mcp-config`. O texto deveria dizer "o arquivo, incluindo tokens de MCP, fica legível no sandbox".
- **Recomendação:** reabrir P14 com um contrato mínimo de chaves (a verificar com o `claude` real) e corrigir a redação do aviso.

### [SEC-046] flock: cobertura limitada e falha de disponibilidade em FS exóticos — Low
- O lock protege só `commit_pair` (setup × setup), no fd de `env_dfd`. O daemon e o `runtime` não o tomam, e isso está correto porque são leitores. O fallback sem lock volta à corrida. Um FS que devolva `EBADF`/`EACCES` (por exemplo alguns NFS com fd somente leitura) faz o setup **falhar fechado** com mensagem fixa. Seguro, mas é uma regressão de disponibilidade nesses FS. Considerar documentar no README/ADR.

### Info
- **[I-1] `smoke-install.sh` clona o `HEAD`, não a árvore de trabalho.** Alterações não commitadas no `install.sh` não são exercitadas, e o smoke passa com falsa confiança. Rodar o smoke depois do commit, ou usar `git stash create` / `rsync` da árvore.
- **[I-2] `_copy_backup`:** `del content` não zera a memória. Aceitável, porque o `.env` é do mesmo uid e o tempo de vida é curto.

## Aceites de Risco
Nenhum (sem Critical/High).

## Oportunidades de Melhoria (Insumo Compound)
1. **Guardrail determinístico (se aprovado):** teste que cobre `threading.excepthook` mais o padrão `key=valor` no `redact` (SEC-044). Teste AST que proíbe `except` que faça `pass` após `fcntl.flock` sem registro, fora de `securefs`.
2. **Guardrail:** `scripts/check.sh` hoje só **avisa** quando o hash da mutação muda. Promover a falha quando `securefs.py` muda sem a regravação do hash em modo CI (`CI=1`).
3. **Contrato do sandbox:** teste que lê `cli_runner.py` e exige que `--strict-mcp-config` esteja presente. Ele é a mitigação em que a aceitação de A1 se apoia; se for removido, A1 vira Medium.
4. **Smoke:** opção `--worktree` no `smoke-install.sh` para validar o working tree (I-1).
5. **Dívida P3 (já registrada na 009):** pacote `securefs/` (A2) e mutação ampliada (A3) seguem em aberto, sem alteração de severidade.

## Handoff
Liberação ao join do Tech Lead. Nenhuma devolução ao Developer é necessária; Medium/Low viram tasks P2/P3 por decisão do TL. Este gate não marca `[x]` no task.md.
