# Task 008 — Hardening do `approval.key` (E/S segura do segredo HMAC no home)

**Tipo:** refactor <!-- hardening de segurança; sem mudança de comportamento funcional esperada -->
**Status:** 🔍 em-refinamento
**Prioridade:** P2 · **Branch:** fix/008-hardening-approval-key · **Criada:** 2026-12-04
**Retomar em:** —
**Retro:** —

## Demanda
Origem: achado do join da task 005 (decisão do usuário em 2026-12-04: "nova task para o approval.key").
`src/cve_agent/approvals/tokens.py:14-26` (`load_or_create_secret(home)`, chamado por `runtime.py:76` com `home_dir()`) lê e cria o segredo HMAC `approval.key` no home **por caminho**: `path.exists/stat/read_text`, `home.mkdir/chmod`, `os.open(path, ...)`. É a mesma classe de risco de SEC-001/002/003 tratada na 005 para o setup (symlink, TOCTOU, dono/permissão), mas em outro módulo. Migrar para o `securefs` (ADR 001, D1/D2/D5) e mover `approvals/tokens.py` de `KNOWN_DEBT` para `HOME_MODULES` no guardrail (`tests/test_securefs_guardrail.py`).

## Contexto para o refinamento (PO)
- Superfície sensível: segredos/chaves/tokens → exige Architect + Security.
- Dívida correlata já registrada (a decidir se entra aqui ou em outra task): `config.load_raw`, `Database`/`state.db`, `init` (`memories/architecture.md`).
- Perguntas abertas: comportamento ao encontrar `approval.key` com symlink, dono diferente ou bits frouxos (hoje: `PermissionError` só para bits de grupo/outros); compatibilidade com chaves existentes; erro fatal no runtime vs aviso.
- Depende de: task 005 entregue (`securefs` na `main`).

## Gate de Completude (PO)
_Pendente de refinamento (PO). Decisões de segurança não podem ser assumidas._

**Premissas assumidas:** nenhuma

## DoD (Critérios de Aceite)
- [ ] _A definir no refinamento._

## Log
- 2026-12-04 — 📋 PO: (intake) → 🔍 em-refinamento — criada a partir do achado da task 005 (approvals/tokens.py); Gate ainda não escrito.
