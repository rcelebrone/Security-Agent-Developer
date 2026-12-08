# cve-agent — CVE Auto-Patcher

Monitora fontes de CVE (OSV, GitHub Advisories, NVD, RSS/CISA KEV), detecta se seus repositórios são
afetados, corrige com um agente de IA em um **git worktree isolado**, abre um **Pull Request**
(nunca commita na branch base, nunca faz merge) e **notifica** a equipe.

## Instalação

**Precisa de:** Python 3.11+, `git`, `gh` (autenticado: `gh auth login`) e uma CLI de IA logada
(`claude`, `gemini` ou `aider`). Recomendado: `bwrap` (`sudo apt install bubblewrap`) para o sandbox.

```bash
git clone https://github.com/rcelebrone/Security-Agent-Developer.git && cd Security-Agent-Developer
./install.sh
```

O `install.sh` cria o `.venv`, instala o pacote e abre o assistente (`cve-agent setup`), que pergunta:
ambiente, IA, repositório alvo (URL do GitHub ou caminho local), política e onde notificar
(Google Chat, Slack, Discord, Telegram ou webhook genérico). Segredos ficam em `~/.cve-agent/.env`
(0600); o `config.yaml` guarda só `${VAR}`. Pode rodar de novo quando quiser.

## Uso

```bash
source .venv/bin/activate
cve-agent status      # confere a configuração
cve-agent scan-now    # um ciclo agora
cve-agent start       # daemon contínuo
```

Por padrão a política é `notify_only` (só avisa). Para abrir PRs, escolha `auto_pr` no assistente.

<details>
<summary>Sem interativo, sem assistente ou problemas na instalação</summary>

- **Script/CI:** `cve-agent setup --yes --repo <url|caminho> --ai claude --notify none`
  (segredos já exportados no ambiente; `auto_pr` só é confirmado em modo interativo).
- **Manual:** `pip install -e '.[dev]'`, `cve-agent init`,
  `cve-agent add-repo --name api --path /caminho --base-branch main --test-command "pytest"`.
- **`erro: falha ao criar o venv`** (Debian/Ubuntu): `sudo apt install python3-venv` ou instale o
  [`uv`](https://docs.astral.sh/uv/); o `install.sh` usa o `uv` automaticamente quando existe.
- **Outro Python:** `PYTHON=/caminho/python3.12 ./install.sh`.
- **Estado em `~/.cve-agent` (ou `CVE_AGENT_HOME`; vazio = padrão `~/.cve-agent`):** `config.yaml`
  e `.env` ficam com permissão `0600`. Home de outro uid é erro fatal. Um symlink em `config.yaml`, no home ou em
  `approval.key` é recusado. Valores do `.env` com `\t` ou separadores Unicode são recusados.
- **Backup de rollback:** se o setup falha após gravar, o estado anterior fica em
  `.cve-agent-rollback-*` (segredos antigos em 0600). É mantido para inspeção; **remoção manual**.
- **Diagnóstico:** `CVE_AGENT_DEBUG=1` mostra classe do erro e `arquivo:linha:função`, sem valores.

</details>

## Modos de execução

| | **Local** (`driver: cli`) | **Servidor** (`driver: api`) |
|---|---|---|
| IA | `claude`, `gemini` ou `aider` já instalados e **logados**: consome os tokens da **sua assinatura** | API direta (Anthropic, Gemini, OpenAI) |
| Credenciais | nenhuma chave de IA no cve-agent | `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` / `OPENAI_API_KEY` |
| Config | `ai_agent: {driver: cli, cli_tool: claude}` | `ai_agent: {driver: api, api_provider: anthropic, model: ...}` |

Servidor com Docker:

```bash
docker build -t cve-agent .
docker run -d --env-file .env -v cve-state:/home/agent/.cve-agent -v /srv/repos:/repos \
  -v $PWD/config.yaml:/home/agent/.cve-agent/config.yaml cve-agent
```

## Segurança

- A descrição da CVE é **dado não confiável**: vai ao agente entre delimitadores aleatórios e com
  instrução de ignorá-la. O agente roda com **allowlist de ferramentas** (sem skip de permissões):
  só edição de arquivos, e shell restrito ao gerenciador de pacotes do ecossistema, ao
  `test_command`.
- Os testes são executados pelo próprio cve-agent (não se confia no "passou" do agente). Falhou:
  até `max_retries_on_test_fail` retentativas; persistindo, o PR sai como **Draft**.
- **Sandbox (`ai_agent.sandbox: auto|bwrap|none`)**: o agente e os testes rodam sob `bubblewrap`
  (raiz somente-leitura, `HOME` oculto, só o worktree gravável). Sem `bwrap`, o cve-agent **recusa
  iniciar** (fail-closed); `sandbox: none` é opt-out consciente. No Docker use `sandbox: none`
  (o container é o isolamento; `bwrap` costuma não funcionar sem privilégios).
- Ambiente do agente por allowlist (`PATH`, `LANG`, ...); extras só via `ai_agent.pass_env`.
  Tokens de GitHub/webhook/IA não chegam ao agente nem aos testes; logs e PRs redigem segredos.
- Git sem hooks no worktree (`core.hooksPath=/dev/null`, `--no-verify`); alterações em hooks,
  `.npmrc`, scripts de `package.json` etc. feitas pelo agente reprovam a CVE (sem PR).
- Instalações usam `--ignore-scripts`; argumentos passam por uma **denylist** não exaustiva (URLs/paths/registries/`--target`/
  `--no-ignore-scripts`...) no driver `api` **e**, no driver `claude`, por um hook PreToolUse
  (`agents/argcheck.py`, mesma validação) — as regras `Bash(prefixo:*)` do claude só casam prefixo.
- `claude` roda com `CLAUDE_CONFIG_DIR` **descartável** (só as credenciais são copiadas); settings,
  hooks e MCP que o agente escrever não persistem no seu `~/.claude`. As credenciais ficam legíveis
  a comandos permitidos dentro do sandbox (inerente ao modo `cli`); prefira `driver: api` em servidor.
  **Atenção:** `~/.claude.json`, incluindo `mcpServers`, é copiado para o perfil descartável do sandbox
  (sem filtragem). O `cli_runner` usa `--strict-mcp-config`, então esses MCPs **não são carregados**, mas
  o arquivo (com eventuais tokens de MCP) fica legível dentro do sandbox, como as credenciais; não
  deixe segredos de MCP em `~/.claude.json` se for usar o modo `cli`.
- Arquivos alterados pelo agente passam por **allowlist de caminhos** (lockfiles e manifestos só em chaves de dependência; o
  *conteúdo* de lockfiles/requirements/Cargo.toml/go.mod não é inspecionado;
  código-fonte comum); configs executáveis (`*.config.js`, `build.rs`, `.pre-commit-config.yaml`,
  `pyproject` fora de dependências etc.) reprovam a CVE.
- `gemini`/`aider` não têm allowlist verificada: exigem `ai_agent.allow_unrestricted_cli: true`.
- `test_command` vem só do `config.yaml` e é executado via `sh -c`: trate o arquivo como confiável.
- Limitações: o agente tem rede (instalar pacotes); no modo `cli` o processo do CLI enxerga as
  próprias credenciais/estado dele (necessário ao login). `max_remediations_per_cycle` (5) limita
  o gasto por ciclo. Validador de argumentos e allowlist são
  defesa em profundidade, não fronteira: o sandbox e a **revisão humana do PR** são os controles
  finais. Faça um smoke test manual com o `claude` real antes do primeiro uso.
- No worktree novo as dependências **não estão instaladas** (node_modules/venv): o agente instala
  o que precisar; testes que dependem de serviços externos podem falhar.

## Aprovação de permissões via webhook

Quando o agente tenta algo **fora da allowlist**, o cve-agent não concede nada sozinho: envia um
webhook `approval_requested` com links assinados **Aprovar/Negar** (uso único, expiram) e o
comando de CLI equivalente. Sem resposta em `approvals.timeout_minutes` (30), o pedido é **negado** e
a CVE fica `PENDING_APPROVAL` (reavaliada após `retry_after_hours`). A aprovação vale só para o
comando exato pedido. Os links abrem uma página de confirmação; só o botão (POST) decide.

```yaml
approvals:
  enabled: true
  timeout_minutes: 30
  listen_host: 127.0.0.1        # no Docker use 0.0.0.0 atrás de proxy com TLS
  listen_port: 8765
  public_base_url: https://cve-agent.example.com   # usado para montar os links
```
Sem endpoint exposto (modo local): `cve-agent approvals` lista e `cve-agent approve|deny <id>` decide.

## Fontes e filtros

`osv` consulta pelos pacotes dos lockfiles dos seus repositórios (a API do OSV não lista
"recentes"; `min_severity`, default MEDIUM); `github_advisories` (`min_severity`), `nvd` (`min_cvss`, `NVD_API_KEY` opcional) e `rss`
(RSS/Atom/JSON Feed/CISA KEV) usam janela incremental com cursor no SQLite.

Lockfiles suportados: package-lock/npm-shrinkwrap, yarn.lock (v1), pnpm-lock, requirements.txt
(`==`), poetry.lock, uv.lock, Cargo.lock, go.mod. **Fora do MVP:** pom.xml, Gemfile.lock, GitLab.

## Desenvolvimento

```bash
scripts/check.sh   # ruff check + ruff format --check + mypy + pytest com cobertura >= 93% (usa .venv/bin/python se existir)
```

O `check.sh` apenas **avisa** ("reexecute a mutação") quando `src/cve_agent/securefs.py` difere do hash
gravado em `scripts/.securefs.sha256`; após reexecutar `scripts/mutation-securefs.py`, regrave o hash.

### Smoke do instalador

```bash
scripts/smoke-install.sh
```

Clona o repositório local num diretório temporário, roda `install.sh --yes --notify none` com
`CVE_AGENT_HOME` temporário e confere `cve-agent --help` (além de `bash -n` e `shellcheck`, se
instalado). Precisa de rede para o `pip install` e fica **fora do pytest**.

### Auditoria de dependências

```bash
pip install -e ".[dev]" && scripts/audit-deps.sh
```

Executa `pip-audit --strict` sobre os pins do ambiente (as versões efetivamente instaladas no venv
via `importlib.metadata`, sem o projeto editável). Requer rede (PyPI/OSV) e fica **fora do
pytest**, que roda offline. Falha fechada: qualquer CVE conhecido, ou impossibilidade de auditar
(ex.: sem rede), termina com exit code diferente de 0. CVE sem correção disponível só passa com
entrada datada e justificada em `.pip-audit-ignore` (`ID  expira AAAA-MM-DD  motivo`); entrada
expirada volta a falhar.

### Comportamento visível de hardening (0.2.4)

- `approval.key` inválida (symlink, FIFO, bits frouxos, curta, não-hex, grande demais) é erro fatal
  com mensagem fixa; para rotacionar, remova o arquivo e reinicie.
- `.env` legado com valor vazio ou com `\t`/separadores Unicode (`\x0b`, `\x85`, U+2028/9 etc.)
  falha no merge do setup, citando só a chave; corrija ou remova a linha.
- `CVE_AGENT_DEBUG=1` mostra apenas classe e `arquivo:linha em função`, nunca a mensagem.
- Sandbox: credenciais symlinkadas, FIFO ou acima do limite (1 MiB / 16 MiB) são puladas com aviso.
- Em runtime o home exato `~/.cve-agent` é corrigido para 0700, com aviso.
- Mutação do `securefs`: `python scripts/mutation-securefs.py` (187 mutantes).
