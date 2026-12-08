# QA Report — Task 002

**Executor:** 🧪 QA Specialist · **Data:** 2026-12-04 · **Iteração:** 2/3 (re-verificação do delta; histórico da Iteração 1/3 abaixo)

## Re-verificação — Iteração 2/3 (delta da devolução 1)
Ambiente: `CVE_AGENT_HOME`/cópias em `/tmp/claude-1000/s/574994021521/scratchpad/qa2/` (repo e `~/.cve-agent` reais não tocados).

| Verificação | Método | Resultado |
|---|---|---|
| Suíte | `pytest --cov=cve_agent -q` | ✅ `179 passed in 25.49s`; TOTAL 93%, `setup_wizard.py` 92% (era 88%) |
| Lint / tipos / shell | `ruff check .` · `mypy src` · `bash -n install.sh` | ✅ All checks passed · ✅ no issues (48 files) · ✅ ok |
| D1 (Sev3) | `_send_test(cfg,"slack")` com google_chat apontando p/ servidor HTTP local + slack em `nonexistent.invalid` | ✅ resultado `'slack: ConnectError'`; servidor google_chat recebeu 0 hits (antes: erro/envio do canal errado). Teste de regressão `test_send_test_targets_only_requested_kind` presente |
| D2 (Sev3) | cópia temporária sem `.venv`: (a) `PYTHON` falso cujo `venv` falha deixando `.venv/bin` parcial; (b) `.venv/bin` parcial pré-semeado + python válido | ✅ (a) exit 1, mensagem clara "falha ao criar o venv (apt install python3-venv)", `.venv` removido (`ls: cannot access`); (b) `[ ! -x .venv/bin/python ]` recria, instala, `setup --yes` ok, `cve-agent status` → `repositórios: 1 · fontes ativas: 4` |
| D3 (Sev4) | `_say` agora usa `escape(_redact(err))`; e2e: slack inválido `SLACKSECRET99` via CLI; `_redact` com segredo do ambiente | ✅ saída `✗ falhou: slack: ConnectError`, `grep -c SLACKSECRET99`=0; segredo digitado vai a `os.environ` (linha 363) e é mascarado (`erro *** fim`); falha de `_validate`/`SetupError` também redigidos (testes `test_setup_error_message_is_redacted`, `test_validate_error_has_no_input_value`). Nota: padrão genérico não mascara URL Slack que NÃO esteja no ambiente (irrelevante no fluxo, pois todo segredo digitado é registrado no env antes do teste) |
| CA-2 (regressão) | wizard interativo, repo local `trunk` com package.json | ✅ `base_branch: trunk`, `test_command: npm test`, `policy: notify_only`; `cve-agent status` exit 0 |
| CA-5 (regressão) | google_chat com `token=SECRETXYZ` | ✅ `.env` 600, dir 700, config 600; `config.yaml` só `${GOOGLE_CHAT_WEBHOOK_URL}`; `grep -c SECRETXYZ` = 0 em stdout/stderr e config |
| CA-8 (regressão) | re-run com config existente, recusar "Atualizar?" | ✅ "setup cancelado; nada foi alterado"; md5 de `config.yaml`/`.env` inalterado |
| Atomicidade | falha de teste de webhook + "Salvar mesmo assim?" = N | ✅ cancelado; home não criado |

**Defeitos abertos após Iteração 2:** nenhum (D1, D2, D3 fechados). Sem Sev1/Sev2. Sem nova Superfície Sensível não prevista.

**Veredito Iteração 2/3: ✅ APROVADO**

---
## Histórico — Iteração 1/3
## Escopo e Ambiente
- Branch `feat/002-setup-wizard`, working tree vs HEAD (`.env.example`, `README.md`, `src/cve_agent/main.py` modificados; `install.sh`, `src/cve_agent/setup_wizard.py`, `tests/test_setup_wizard.py` novos).
- Linux/WSL2, Python 3.12 (.venv do projeto); `install.sh` testado também com python3.14 de sistema (sem `python3-venv`). `bwrap`, `gh` (autenticado) e `claude` presentes no host; ausência simulada via `PATH` restrito.
- Todos os testes exploratórios usaram `CVE_AGENT_HOME` em `/tmp/claude-1000/s/574994021521/scratchpad/qa/*` (o `~/.cve-agent` real não foi tocado).

## Execução
| Verificação | Comando / Método | Resultado |
|---|---|---|
| Suíte de testes | `pytest --cov=cve_agent -q` (re-executada) | ✅ `171 passed in 23.88s`; cobertura TOTAL 92%, `setup_wizard.py` 88%, `main.py` 88% |
| Lint | `ruff check .` | ✅ No issues found |
| Tipos | `mypy src` | ✅ No issues found |
| Sintaxe shell | `bash -n install.sh` | ✅ ok (shellcheck não instalado) |
| CA-1 | `install.sh --yes --repo <git local> --name t` em cópia limpa (sem `.venv`) | ✅ com ressalva (D2): 1ª execução com python3.14 sem `python3-venv` falhou com mensagem clara do Debian; 2ª execução criou/instalou (via fallback uv), `setup` rodou e `.venv/bin/cve-agent status` → `repositórios: 1 · fontes ativas: 4`, exit 0. Re-execução idempotente (exit 0). |
| CA-2 | `cve-agent setup` interativo (IA claude, repo local, defaults, google_chat) | ✅ `config.yaml` gerado: `base_branch: trunk` (detectada), `test_command: npm test` (sugerido de package.json), `policy: notify_only`; `cve-agent status` → exit 0 |
| CA-3 | `setup --yes --repo https://github.com/octocat/Hello-World --name hw` (clone real) | ✅ clonado em `h3/repos/octocat-Hello-World`, `path` e `base_branch: master` cadastrados. 2ª execução com `octocat/Hello-World` → "mantendo o cadastro existente" (clone reutilizado). Entradas inválidas (`https://evil.com/a/b`, `https://github.com/../x`, `git@github.com:a/..`, `../../etc`, `...;rm -rf`, `-oProxy=x/y`) → "referência de repositório inválida", exit 1 |
| CA-4 | `PATH` restrito (só git): lista `gh`, `gh autenticado`, `bwrap`, `rg`, `claude`, `gemini`, `aider` com hint; aviso "claude não está no PATH"; pergunta sobre `sandbox: none` (default N) | ✅ Sem consentimento → erro claro "instale bubblewrap", exit 1, sem quebrar; com `y` → `sandbox: none` gravado e aviso explícito exibido |
| CA-5 | webhook google_chat `https://…/SECRETXYZ/…` via prompt oculto | ✅ `.env` modo 600, dir 700, `config.yaml` (600) só com `url: ${GOOGLE_CHAT_WEBHOOK_URL}`; `grep -c SECRETXYZ` na saída completa = 0. Também 0 vazamentos para `SLACKSECRET99` (stdout/stderr e config.yaml). Obs.: em stdin não-TTY o `getpass` do Python cai em fallback com eco (aviso `GetPassWarning`) — comportamento esperado fora de TTY; em TTY a entrada é oculta. |
| CA-6 | `.env` com `PATH='/evil'`, `LD_PRELOAD`, `SLACK_WEBHOOK_URL`, `NVD_API_KEY`; `SLACK_WEBHOOK_URL=exported` no ambiente; `load_env_file()` | ✅ carregou só `['GOOGLE_CHAT_WEBHOOK_URL','NVD_API_KEY']`; `SLACK_WEBHOOK_URL` permaneceu `exported`; `PATH` e `LD_PRELOAD` não alterados. O callback `_main` da CLI chama `load_env_file()` em todo comando. |
| CA-7 | webhook slack em `nonexistent.invalid`, aceitar teste, recusar "Salvar mesmo assim?" | ⚠️ ✅ com defeito D1: resultado mostrado sem URL (`✗ falhou: google_chat: HTTP 400`) e "n" cancela sem alterar nada (md5 de `config.yaml` e `.env` idênticos); "y" salva. Porém o teste foi enviado ao notifier errado (ver D1). |
| CA-8 | re-run com config existente: (a) recusar "Atualizar?" → "setup cancelado; nada foi alterado"; (b) repo já cadastrado → "Substituir?" default N → "mantendo o cadastro existente"; (c) `--yes` duas vezes com mesmo `--name` | ✅ md5 inalterado em (a) e (c); sem sobrescrita sem confirmação |
| CA-9 | `setup --yes --repo … --name t1 </dev/null` (sem TTY), 2x; `--policy auto_pr` explícito; `--yes` sem `--repo` | ✅ exit 0 sem prompts; `policy: notify_only` por default; `auto_pr` só com flag explícita (`t2`); sem `--repo` → erro "modo --yes: informe … por flag" |
| CA-10 | suíte+ruff+mypy acima; README (+22/−7 linhas, seção `install.sh`/`setup`/`--yes`) e `.env.example` (+SLACK/DISCORD/NVD e nota 0600) | ✅ |
| Atomicidade / abort | Entrada inválida/EOF no meio do wizard (várias execuções) | ✅ nenhum `config.yaml`/`.env` criado (home inexistente após falha na etapa 3) e md5 inalterado em re-runs abortados |

## Defeitos Encontrados
- **[D1][Sev3]** ✅ CORRIGIDO (It. 2) Teste de envio usa o notifier errado — `src/cve_agent/setup_wizard.py:291-309` (`_send_test` envia `notifiers[0]`). Em re-execução com mais de um webhook habilitado (ex.: google_chat já salvo + slack recém-configurado), a mensagem de teste vai para o primeiro da lista, não para o canal que acabou de ser informado; o resultado (ok/falha) é de outro canal e pode levar a salvar um webhook novo não validado, ou a bloquear por falha de outro. Reprodução: setup com google_chat salvo; re-rodar escolhendo slack com URL inválida e aceitar o teste → saída `✗ falhou: google_chat: HTTP 400`. Também enviou mensagem real ao google_chat salvo. Sugestão: filtrar/validar apenas o webhook do tipo `kind` recém-configurado. Workaround: nenhum confiável além de desabilitar os demais.
- **[D2][Sev3]** ✅ CORRIGIDO (It. 2) `install.sh` deixa `.venv` parcial quando `python -m venv` falha (ex.: Debian sem `python3-venv`; `install.sh:24-27`). Na re-execução o teste `[ ! -d .venv ]` pula a criação e segue com venv sem pip (só funciona porque há `uv`; sem `uv` cai no erro "o venv não tem pip"). Sugestão: remover `.venv` quando a criação falhar (ou validar `.venv/bin/python -m pip`/`ensurepip` antes de reutilizar). Mensagem original do Debian é clara.
- **[D3][Sev4]** ✅ CORRIGIDO (It. 2) NFR/Notas do Architect dizem "erros passam por `Redactor`", mas `_say(f"✗ falhou: {err}")` (`setup_wizard.py:537`) imprime `str(exc)` do notifier sem `Redactor`. Hoje o texto observado é seguro (`HTTP 400`, sem URL), então sem vazamento comprovado; é defesa em profundidade a cargo do Security/Review.

## Oportunidades de Melhoria (Insumo Compound)
- **[OM-QA-1]** Cobertura do teste de envio e do clone/`gh` depende só de fakes; ausência de teste de multi-webhook permitiu D1 → **Guardrail sugerido:** teste de regressão (`test_send_test_targets_configured_kind`) + `coverage-gate` com threshold por módulo (`--cov-fail-under=85` para `setup_wizard.py`, hoje 88%) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-2]** `install.sh` sem verificação estática automática (shellcheck ausente) → **Guardrail sugerido:** step determinístico `bash -n install.sh && shellcheck install.sh` no CI/`linter-enforcer` e smoke de instalação em container limpo (Dockerfile já existente) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente
- **[OM-QA-3]** (parcialmente atendida: testes de redação adicionados na It. 2) Redação de erros em saída de wizard é convenção, não garantia → **Guardrail sugerido:** teste que roda o wizard com webhook falso e falha forçada e faz `assert secret not in stdout+stderr` (parametrizado por `kind`) · **Decisão do usuário:** [ ] Aprovada | [ ] Rejeitada | [x] Pendente

## Critérios de Saída
- [x] Todos os CAs do DoD verificados individualmente (CA-1..CA-10, com ressalvas D1/D2)
- [x] Suíte completa executada e verde (171 passed, 92% cobertura, ruff e mypy limpos)
- [x] Zero defeitos Sev1/Sev2 abertos
- [x] Superfícies Sensíveis avaliadas: 🔒 Security já no fan-out (segredos/`.env`, entrada → argv, webhooks/integrações externas). Nenhuma superfície **não prevista** encontrada. Observação para o Security: o teste de webhook faz tráfego real a canais já salvos (D1) e `install.sh` executa `pip install -e .` com rede.

**Veredito:** ✅ APROVADO (com 2 defeitos Sev3 e 1 Sev4 para decisão do Tech Lead sobre bloquear ou não)
<!-- Gate paralelo (manager § 🔀): o QA NÃO altera o task.md — o join do TL consolida Status e Log. -->

## Anexo de decisão (task 009, 2026-12-08, sob mandato de autonomia do usuário)
- **OM-QA-1:** aprovada/atendida — `scripts/check.sh` impõe cobertura global ≥ 93% (limiar por módulo adiado).
- **OM-QA-2:** aprovada/atendida — `scripts/smoke-install.sh` (`bash -n`, `shellcheck` se disponível, instalação em clone limpo).
- **OM-QA-3:** atendida — `tests/test_setup_e2e.py` (nenhum segredo em stdout/stderr/environ) da task 008.
