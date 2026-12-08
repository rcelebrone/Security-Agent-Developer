# Re-verificação independente da task 004 (feita na task 009)

Contexto: os gates originais (QA/Security/Review) da 004 foram escritos pelo próprio Tech Lead em persona-shift (violação registrada no Log). Esta re-verificação foi feita em contexto limpo, sobre o `.gitignore` e o `tests/test_gitignore.py` atuais. Commit de origem: `3cde8f4`. Nenhum arquivo além deste foi alterado.

## QA

**Veredito: ✅ APROVADO** (Iteração: 1/3)

### Execução real
- `.venv/bin/python -m pytest tests/test_gitignore.py -q` → `11 passed in 0.06s`.
- `git ls-files -ci --exclude-standard` (repo real, somente leitura) → vazio, exit 0. Nenhum arquivo rastreado é ignorado.
- Arquivos rastreados que casam com os padrões locais: apenas `.env.example`, que é a exceção esperada.
- `git check-ignore -v --no-index` foi rodado num repo temporário em `/tmp/claude-1000/s/600004058459/scratchpad/gi` com cópia do `.gitignore` atual. O repo real não foi tocado.

### Critérios de aceite
| CA | Resultado | Evidência |
|---|---|---|
| CA-1: config, segredo e estado locais são ignorados | ✅ | `config.yaml` (linha 14), `.env` (4), `.env.local` e `.env.prod` (12), `state.db`, `state.db-wal`, `state.db-shm`, `state.db.bak` (15), `approval.key` (16), `.cve-agent/config.yaml` e `.cve-agent/repos/x/package.json` (17). Em subdiretórios também: `sub/config.yaml`, `sub/.env.local`, `sub/approval.key`. |
| CA-2: exemplos continuam versionados | ✅ | `.env.example` casa com a regra de negação `!.env.example` (linha 13), então não é ignorado. `config.example.yaml` não casa com nenhuma regra. |
| CA-3: nada rastreado passa a ser ignorado | ✅ | `git ls-files -ci --exclude-standard` vazio. Arquivos legítimos não são ignorados: `src/cve_agent/config.py`, `tests/test_config.py`, `config.yml`, `config.yaml.example`, `.envrc`, `docs/config.yaml.md`. |

Ressalva: a parte "suíte completa, ruff e mypy verdes" do CA-3 não foi reexecutada aqui. O escopo pedido era só o gate do gitignore, e a suíte completa pertence à task 009.

### Defeitos
Nenhum Sev1 ou Sev2. Superfícies sensíveis: segredos e chaves. A regra de ignore é uma defesa e não introduz vulnerabilidade.

### Oportunidade de Melhoria (insumo compound)
`tests/test_gitignore.py` usa `--no-index` e uma lista fixa de caminhos. Guardrail determinístico proposto, se o usuário aprovar:
- (a) Adicionar ao `scripts/check.sh` o comando `git ls-files -ci --exclude-standard` e falhar se a saída não for vazia. Isso pega o caso inverso: arquivo versionável que passou a ser ignorado.
- (b) Adicionar casos negativos ao teste, como `config.yml`, `src/cve_agent/config.py` e `.envrc`.

## Review (perspectiva independente do TL)

**Veredito: ✅ APPROVED com observações Sev3/Sev4 não bloqueantes** (Iteração: 1/3)

Regras avaliadas (`.gitignore:11-17`): `.env.*`, `!.env.example`, `config.yaml`, `state.db*`, `approval.key`, `.cve-agent/`.

### Achados
1. **Sev3 — `state.db*` é amplo demais.** Casa com qualquer arquivo ou diretório cujo nome comece por `state.db`, em qualquer profundidade. Exemplos confirmados no teste: `docs/state.db.md` e `scripts/state.db-schema.sql` seriam ignorados, e esses poderiam ser versionáveis. Hoje nenhum arquivo rastreado é afetado. Recomendação: restringir a `state.db`, `state.db-wal`, `state.db-shm` e `state.db-journal`, ou ancorar com `/state.db*`. Em contrapartida, o glob cobre os sufixos reais do SQLite (`-wal`, `-shm`, `-journal`) e backups.
2. **Sev3 — `.env.*` pega `.env.example.bak` e variantes.** O padrão ignora `.env.example.bak`. É inofensivo e arguably desejável. Qualquer novo template, como `.env.sample` ou `.env.template`, seria ignorado silenciosamente e exigiria nova exceção `!`. Recomendação: documentar isso em comentário no `.gitignore`.
3. **Sev3 — `approval.key` não cobre variantes.** `approval.key.bak`, `approval.key.old` e `*.pem` não são ignorados. A chave pode ser copiada como backup dentro do clone e ser commitada. Recomendação: `approval.key*`, e avaliar `*.key` e `*.pem`.
4. **Sev3 — `config.yaml` sem âncora.** Ignora também `config.yaml` em subdiretórios (`sub/config.yaml`). Isso é intencional para o caso de `CVE_AGENT_HOME` apontar para dentro do clone, e nenhum arquivo rastreado é afetado. Variantes `config.yml` e `config.local.yaml` não são ignoradas, o que pode vazar webhooks se o usuário usar outro nome. O código oficial usa `config.yaml`, então é risco baixo.
5. **Sev4 — `.env.example/x` não é ignorado.** Está correto, porque a negação só vale para o nome exato. Mencionado apenas por completude.
6. **Sev4 — `.cve-agent/` com barra final.** Casa apenas diretório, o que é correto. Um arquivo chamado `.cve-agent` não seria ignorado, e isso é irrelevante na prática.
7. **Sev4 — `.gitignore` só trata `.env` e `.env.*`.** `.envrc` não é ignorado. Não é segredo do projeto, então está OK.

### Risco de ocultar arquivo versionável
Zero ocorrências hoje: `git ls-files -ci --exclude-standard` está vazio e `.env.example` está rastreado. O risco futuro está concentrado no `state.db*` (achado 1).

### Observações de processo
- A violação de gates por persona-shift continua registrada no Log da 004. Esta re-verificação a sana de forma independente para o escopo do `.gitignore`.
- A task 004 não tem uma oportunidade de melhoria formal. O guardrail está descrito na seção QA.

### Decisão
Sem Sev1 ou Sev2, então a entrega da 004 permanece válida. Os achados 1 e 3 são candidatos a task P3 de endurecimento (`state.db*` mais restrito e `approval.key*`). Cabe ao Tech Lead e ao usuário decidir.
