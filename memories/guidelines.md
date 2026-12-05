# Memória de Diretrizes e Restrições (Raiz)

> **Nota:** memória viva preenchida pela skill `.claude/skills/compound/SKILL.md`, pelo bootstrap ou por decisões da squad. Contém convenções globais de código e o tom de voz. **Decisões arquiteturais NÃO vivem aqui** — vão em `memories/architecture.md`.
> **Arquitetura Sináptica (Otimização de Tokens):** NUNCA acumule todas as regras e feedbacks de ciclos neste arquivo raiz. Mantenha-o enxuto (~50–100 linhas). Padrões de componentes, regras de bibliotecas, feedbacks específicos do usuário e antipadrões de módulos (ex.: "Padrão do Botão de Pagamento", "Política de Cliente HTTP") vão para **Nós Atômicos de Memória** em `memories/implementations/<dominio>-<assunto>.md` com Header Semântico YAML (`summary`, `when_to_read`, `connections`, `harness`) + linha em `memories/implementations/INDEX.md`.
> **Protocolo de atualização:** entradas datadas `[AAAA-MM-DD][Task NNN]`, append-only; em conflito, marque a antiga com `[SUPERSEDED em AAAA-MM-DD]`. Mecânica completa: skill `compound`.

## Restrições e Aprendizados Técnicos

- [2026-12-04][bootstrap] Lint/format: ruff (E,F,I,B,UP; E501 ignorado, line-length 100) e `ruff format`; tipos: mypy strict com plugin pydantic. Gates antes de entregar: `ruff check .`, `mypy src`, `pytest --cov=cve_agent`.

## Regras de Implementação (convenções e antipadrões)

- [2026-12-04][bootstrap] Convenções: `from __future__ import annotations`; subprocessos sempre com argv em lista via `cve_agent.proc` (sem shell); código novo com testes (httpx.MockTransport para HTTP, git real em tmp_path para git_ops); IDs de CVE validados antes de virar nome de branch; nunca logar URLs de webhook/tokens (mensagens de erro sem URL); estado de CVE só muda via `Database.set_status`.
- [2026-12-04][Task 002] Segredos: nunca em config.yaml/logs/erros; arquivos de segredo só são lidos via `fstat` no mesmo fd com `S_ISREG`+dono+0600 e `O_NOFOLLOW|O_NONBLOCK` — detalhes em `memories/implementations/setup-wizard-secrets.md`. Erros do pydantic: `errors(include_input=False)`.
- [2026-12-04][Task 003] Instalação: mudança em `install.sh`/README de instalação exige smoke em **clone limpo** (`git clone` + `CVE_AGENT_HOME` temporário + `./install.sh --yes --repo <path> --ai claude --notify none`) — o working tree mascarou o defeito do `python3-venv` ausente; `install.sh` não tem teste automatizado (dívida P3: avaliar um smoke script).

## 🎭 Personalidade e Tom de Voz

- **Tom atual:** Neutro <!-- default; alterado no bootstrap a pedido do usuário -->
- **Diretrizes de tom:** as interações da squad refletem o tom escolhido sem comprometer a clareza técnica.

---
**Instrução para a Squad:** consulte antes de codificar; atualize ao final de cada ciclo com restrições, sintaxe e padrões aprendidos (arquitetura vai em `memories/architecture.md`).
