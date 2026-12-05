# Task 003 — README enxuto + validação de instalação em clone limpo

**Tipo:** docs
**Status:** 📦 entregue
**Prioridade:** P2 · **Branch:** docs/003-readme-clean-install · **Criada:** 2026-12-04
**Retomar em:** —
**Retro:** —

## Demanda
"faz o teste num clone limpo e melhora o readme para ficar o mais simples e objetivo possivel"

## User Stories
- **US001** — Como dev recém-chegado, quero instalar seguindo um README curto, para ter o agente configurado com o mínimo de esforço.

## Gate de Completude (PO)
| # | Pergunta | Resposta |
|---|---|---|
| 1 | Escopo | Dentro: README.md (reescrita enxuta) + teste de instalação em clone limpo. Fora: código, install.sh (só ajustado se o teste revelar defeito, com nova ida ao TL). |
| 2 | Comportamento esperado | README começa pelo caminho feliz (clone → ./install.sh → uso) em poucos comandos; detalhes (modos, Docker, arquitetura) abaixo e concisos. |
| 3 | Edge cases / resolvido | Comandos do README rodam como escritos num clone novo (git clone do repo local); falhas encontradas são reportadas. |
| 4 | Dependências externas | Nenhuma (clone local via file path; sem rede de GitHub; pip precisa de rede para PyPI). |
| 5 | Regras de negócio | n/a (docs). |

**Premissas assumidas:** nenhuma

## NFRs
- Sem segredos/endpoints internos no README.

## DoD (Critérios de Aceite)
- [x] **CA-1** (US001): Dado um clone limpo, quando se executa o caminho do README, então a instalação conclui e `cve-agent status` responde.
- [x] **CA-2** (US001): Dado o README, então o caminho feliz cabe no topo em ≤ 3 comandos e todo comando citado existe na CLI.
- [x] **CA-3**: Nenhuma informação funcional relevante do README anterior foi perdida sem destino (movida ou removida de propósito).

## Notas do Architect
> ⚡ **Fast-track — Architect (2026-12-04):** sem impacto arquitetural (docs-only; rota 📚 pula PO/Architect/QA/Security por definição).

## Checklist de Implementação (TL)
### Grupo G1 — arquivos: README.md, install.sh · depende de: —
- [x] **T001** [P1] Rodar instalação em clone limpo (tmp, CVE_AGENT_HOME temporário) e registrar saída em Evidências.
- [x] **T002** [P1] Reescrever README.md enxuto; validar cada comando contra `cve-agent --help`.
- [x] **T003** [P1] (achado do T001) install.sh: fallback `uv venv` quando `python -m venv` falha (sem python3-venv); re-testar em clone limpo.

### Gates
- [x] Review aprovado (`review.md`) — exatidão vs código, sem segredos
- [x] Entrega fechada + DoD validado pelo PO

## Riscos Aceitos
- nenhum

## Evidências
- T001 (antes do fix): `git clone` limpo + `./install.sh --yes ...` (py3.14, sem python3-venv) → `erro: falha ao criar o venv`, abortou (uv disponível mas não usado).
- T003 (depois): novo clone limpo, `CVE_AGENT_HOME` temporário → install.sh concluiu (venv via uv, pip via uv, assistente 5/5 ok); `cve-agent status` → "repositórios: 1 · fontes ativas: 4"; config.yaml e state.db criados com 0600. Reexecução com `PYTHON=python3.14` também ok. `bash -n install.sh` ok.
- T002: flags citadas no README conferidas em `cve-agent setup|add-repo --help`; sem segredos/URLs internas no README (grep).

## Log
- 2026-12-04 — 👑 TL: (intake) → 🧭 planejada — rota docs: plano curto; PO/Architect/QA/Security pulados por definição da rota.
- 2026-12-04 — 👑 TL: escopo ampliado — T001 revelou defeito no install.sh (clone limpo, py3.14 sem python3-venv: aborta mesmo com uv). T003 adicionado; sem impacto em superfície sensível; review cobre o delta de código.
- 2026-12-04 — 👑 TL: 🧭 planejada → 🚚 aprovada-para-entrega — T001–T003 feitos; review.md APPROVED (rota docs: QA/Security/PO/Architect pulados por definição).
- 2026-12-04 — 🚀 Ops: aprovada-para-entrega → ciclo local fechado — 0.2.1, commit 6530e03 (181 testes, ruff ok).
- 2026-12-04 — 📋 PO: aprovada-para-entrega → 📦 entregue — DoD validado.
