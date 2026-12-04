# Memória de Negócio — Regras e Domínio (Requisitos Funcionais)

Este arquivo centraliza e persiste exclusivamente as regras de negócio intrínsecas e os **Requisitos Funcionais** da aplicação: "o que o sistema faz", para quem e sob quais lógicas.

> **Fronteira:** NÃO coloque tecnologias de infra ou macro-arquitetura (isso vai em `memories/architecture.md`) nem regras de convenção/clean-code de linguagem (isso vai em `memories/guidelines.md`).
> **Arquitetura Sináptica (Otimização de Tokens):** NÃO acumule regras específicas de módulos, fluxos ou features neste arquivo raiz. Mantenha aqui apenas o glossário e invariantes core (~50–100 linhas). Qualquer aprendizado de ciclo (ex.: regras do botão de pagamento, cálculo de frete, checkout) DEVE ser criado como um **Nó Atômico de Memória** em `memories/implementations/<dominio>-<assunto>.md` (usando `memories/templates/memory-node.md`) com Header Semântico YAML e conexões sinápticas (`connections`), indexado em `memories/implementations/INDEX.md`.
> **Protocolo de atualização:** entradas datadas `[AAAA-MM-DD][Task NNN]`, append-only — nunca reescreva entradas antigas; em conflito, marque a antiga com `[SUPERSEDED em AAAA-MM-DD]`. Mecânica completa: skill `compound`.

Nasce em branco em projetos novos e **é constantemente abastecido pelo Product Owner (e pela squad)** conforme as funcionalidades evoluem.

## 1. Glossário de Domínio e Terminologia

- [2026-12-04][bootstrap] CVE: vulnerabilidade pública (CVE-AAAA-NNNN) ou advisory (GHSA/OSV). `NormalizedCVE` é o modelo único entre fontes; id canônico = alias CVE quando existe. Estados por (CVE, repo): NEW, NOT_AFFECTED, FIXED, PR_OPEN, FAILED, IGNORED, PENDING_APPROVAL, NOTIFIED.

## 2. Regras de Negócio Core (o que a aplicação restringe lógica ou operacionalmente)

- [2026-12-04][bootstrap] O cve-agent monitora fontes (OSV, GitHub Advisories, NVD, RSS/JSON/CISA KEV), detecta repositórios afetados e aciona um agente de IA para corrigir em worktree isolado, abrir PR e notificar por webhook. Nunca commita na branch base e nunca faz merge. Política por repo: `auto_pr` ou `notify_only`. Teste falhando após 1+N tentativas → PR Draft. Ação fora da allowlist do agente exige aprovação humana via webhook (links assinados) ou CLI; sem resposta no prazo = negado.

## 3. Direitos de Acesso e Entidades Funcionais (regras de permissão de usuário)

- [2026-12-04][bootstrap] Quem opera o agente decide o modo: local (`driver: cli`, usa a assinatura logada de claude/gemini/aider) ou servidor (`driver: api`, chaves por env). Aprovar/negar pedidos de permissão = quem recebe o webhook ou tem acesso à CLI/DB local.

---
**Instrução para a Squad:** consulte e atualize este arquivo na fase de Refinamento (Product Owner). Regras de domínio orientadas ao problema do usuário vivem aqui para não se perder ao longo do desenvolvimento.
