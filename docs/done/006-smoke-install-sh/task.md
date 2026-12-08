# Task 006 — Smoke automatizado do install.sh

**Tipo:** feature
**Status:** 📦 entregue
**Prioridade:** P3 · **Branch:** feat/006-smoke-install-sh · **Criada:** 2026-12-04
**Retomar em:** —
**Retro:** n/a

## Demanda
Origem: task 005 (item P5), decomposta a pedido do usuário em 2026-12-04. Hoje não há teste do `install.sh`; o defeito do `python3-venv` ausente só apareceu em clone limpo (task 003). Criar um smoke rodável localmente/CI: clone limpo + `CVE_AGENT_HOME` temporário + `./install.sh --yes --repo <path> --ai claude --notify none`.

## User Stories
- **US001** — Como mantenedor, quero um script de smoke do instalador para detectar regressões de instalação em clone limpo antes de publicar.

## Gate de Completude (PO)
| # | Pergunta | Resposta |
|---|---|---|
| 1 | Escopo | _Pendente de refinamento (PO)._ Dentro: script de smoke + documentação de uso. Fora: pipeline de CI remoto (a avaliar). |
| 2 | Comportamento esperado | _Pendente._ |
| 3 | Edge cases / "resolvido" | _Pendente._ |
| 4 | Dependências externas | _Pendente._ (git, python3, uv/venv; sem rede além do clone local.) |
| 5 | Regras de negócio | _Pendente._ |

**Premissas assumidas:** nenhuma

## DoD (Critérios de Aceite)
- [x] Entregue pela task 009 (`docs/done/009-fechar-pendencias/`): `scripts/smoke-install.sh` + teste + README.

## Log
- 2026-12-04 — 📋 PO: (intake) → 🔍 em-refinamento — decomposta da task 005 (item P5); Gate ainda não escrito.
- 2026-12-08 — PO: em-refinamento → entregue — encerrada e entregue pela task 009 (mandato do usuário: fechar todas as pendências).
