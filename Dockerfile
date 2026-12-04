# Modo server: driver "api" com chaves por variável de ambiente.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ripgrep curl ca-certificates \
 && curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /usr/share/keyrings/githubcli.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/githubcli.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list \
 && apt-get update && apt-get install -y --no-install-recommends gh \
 && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 agent
WORKDIR /app
COPY pyproject.toml README.md config.example.yaml ./
COPY src ./src
RUN pip install --no-cache-dir .

USER agent
ENV CVE_AGENT_HOME=/home/agent/.cve-agent
# Dentro do container configure ai_agent.sandbox: none (o container é o isolamento).
# Aprovações: o servidor escuta em 0.0.0.0 dentro do container; publique/proxie com TLS.
VOLUME ["/home/agent/.cve-agent", "/repos"]
EXPOSE 8765
ENTRYPOINT ["cve-agent"]
CMD ["start"]
