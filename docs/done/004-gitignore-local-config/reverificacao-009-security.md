# Re-verificação de segurança (contexto limpo) — task 004 `.gitignore` (solicitada na task 009)

**Data:** 2026-12-08 · **Escopo:** `.gitignore` atual, `tests/test_gitignore.py`, commit 3cde8f4 · **Iteração:** 1/3
**Método:** repo git temporário em `/tmp/claude-1000/s/600004058459/scratchpad/g4` com cópia do `.gitignore`, ~50 arquivos criados, `git add -A --dry-run` e `git status --ignored`. Nada no repositório real, no git ou em `~/.cve-agent` foi alterado.
**Nota de processo:** os gates originais da 004 rodaram em persona-shift (violação já registrada no Log da task); esta re-verificação é independente.

## Veredito: ⚠️ LIBERADO COM RESSALVAS — 1 achado High (SEC-004-R1) a corrigir; 3 Medium/Low

O núcleo pedido (config.yaml, .env*, state.db*, approval.key, .cve-agent/) está coberto. Mas os artefatos que o próprio código gera nas tasks 005/008 NÃO estão cobertos.

## Cobertura verificada

| Item | Resultado |
|---|---|
| `config.yaml` (raiz e subdir) | ignorado |
| `.env`, `.env.local`, `.env.prod`, `.env.bak`, `.env.example.bak` | ignorados |
| `.env.example`, `config.example.yaml` | versionáveis (correto) |
| `state.db`, `-wal`, `-shm`, `.bak`, `.tmp`, `.lock` | ignorados (glob `state.db*`) |
| `approval.key` | ignorado |
| `.cve-agent/` (raiz e subdiretório) | ignorado |
| `.venv/` | ignorado |
| `venv/`, `env/`, `x/.venv/` | `venv/` e `env/` NÃO ignorados; `x/.venv/` ignorado (padrão sem barra inicial casa em qualquer nível) |
| `.cve-agent-rollback-*` | **NÃO ignorado** |
| `.cve-agent-tmp-*` | **NÃO ignorado** |
| cache pip-audit | **NÃO ignorado** |
| `*.key`/`*.pem`/`approval.key.{bak,old,tmp}` | **NÃO ignorados** |
| `config.yaml.bak/.orig/~` | **NÃO ignorados** |

Arquivos rastreados hoje que casam com padrões sensíveis: apenas `.env.example` (ok).

## Achados

### SEC-004-R1 — High — backups de rollback e temporários do securefs commitáveis
`securefs.py` cria `.cve-agent-rollback-<16hex>` (hardlink/cópia 0600 do `.env` anterior, que contém webhook/segredos) e `.cve-agent-tmp-*` (conteúdo de `.env`/`approval.key` antes do rename). O backup é **preservado de propósito** em falha (`rollback_backup_names`, aviso no wizard). Se o home for o clone (`CVE_AGENT_HOME` dentro do repo — edge case 3 da própria 004), `git add -A` o inclui (confirmado no dry-run: `.cve-agent-rollback-20260101` listado). Vazamento de segredo por commit acidental; usuário autenticado/dev com condição comum → High.
**Correção:** adicionar `.cve-agent-rollback-*` e `.cve-agent-tmp-*` ao `.gitignore` + casos no `tests/test_gitignore.py`.

### SEC-004-R2 — Medium — chaves/certificados e backups de segredo por sufixo
`approval.key.bak|.old|.tmp`, `.approval.key.tmp`, `*.key`, `*.pem`, `config.yaml.bak|.orig|~`, `config.yml` passam. Backup manual do usuário (`cp approval.key approval.key.bak`, comum e sugerido por práticas de rotação) fica commitável. **Correção sugerida:** `approval.key*`, `config.yaml*` (com `!config.example.yaml` já distinto pelo nome), `*.key`, `*.pem`, `.envrc`.

### SEC-004-R3 — Medium — cache `pip-audit` e venvs alternativos
Sem entrada para cache do pip-audit (`.pip-audit-cache/`, `.cache/`), nem `venv/`, `env/`. Cache não é segredo, mas polui `git add -A` e pode ocultar arquivos sensíveis em meio ao ruído (e venvs podem conter tokens de índice em `pip.conf`/`pyvenv`). **Correção:** `venv/`, `env/`, `.pip-audit-cache/`, `.cache/`.

### SEC-004-R4 — Low — higiene de build/cobertura
`.tox/`, `dist/`, `build/`, `htmlcov/`, `coverage.xml`, `.coverage.*`, `*.log`, `.DS_Store`, `node_modules/` não ignorados. Sem vetor direto de segredo; logs (`*.log`) podem conter webhook em mensagens de erro.

### SEC-004-R5 — Low (teste) — lacunas no harness
`tests/test_gitignore.py` usa `check-ignore --no-index` sobre 9 caminhos fixos: não cobre rollback/tmp/`.pem`/backups, nem valida o `.gitignore` por criação real de arquivos. Reforçar com os casos acima e um teste que assegure `git ls-files -ci --exclude-standard` vazio.
Observação positiva: `!.env.example` após `.env.*` funciona; `.env.example.bak` é ignorado (ok).

## Limitação conhecida (não é gap do .gitignore)
`.gitignore` não protege arquivos já rastreados nem `git add -f`; é guardrail de higiene, não controle forte. Recomendável hook pre-commit/CI.

## Oportunidades de Melhoria (Insumo Compound)
- Guardrail determinístico (se aprovado): hook `pre-commit`/passo em `scripts/check.sh` que falha se `git ls-files` ou `git add -A --dry-run` contiver `*.key|*.pem|.env*(≠.env.example)|state.db*|.cve-agent-*|config.yaml*(≠example)`.
- Teste de contrato que derive os prefixos (`TMP_PREFIX`, `BAK_PREFIX` de `securefs.py`) e verifique que estão no `.gitignore`, evitando divergência futura.

## Aceites de Risco
Nenhum (SEC-004-R1 deve ser corrigido, não aceito; aceite exigiria ciência explícita do usuário).
