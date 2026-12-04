"""Constrói os adapters habilitados a partir da configuração."""

from __future__ import annotations

import httpx

from cve_agent.config import (
    GitHubAdvisoriesSource,
    NVDSource,
    OSVSource,
    RSSSource,
)
from cve_agent.notifications.base import validate_webhook_url
from cve_agent.sources.base import VulnerabilitySourceAdapter
from cve_agent.sources.github_adv import GitHubAdvisoriesAdapter
from cve_agent.sources.nvd import NVDAdapter
from cve_agent.sources.osv import OSVAdapter
from cve_agent.sources.rss_custom import RSSAdapter


def build_adapters(
    sources: list[OSVSource | GitHubAdvisoriesSource | NVDSource | RSSSource],
    client: httpx.AsyncClient,
) -> list[VulnerabilitySourceAdapter]:
    adapters: list[VulnerabilitySourceAdapter] = []
    for s in sources:
        if not s.enabled:
            continue
        if isinstance(s, OSVSource):
            adapters.append(OSVAdapter(client, min_severity=s.min_severity))
        elif isinstance(s, GitHubAdvisoriesSource):
            adapters.append(GitHubAdvisoriesAdapter(client, min_severity=s.min_severity))
        elif isinstance(s, NVDSource):
            adapters.append(NVDAdapter(client, min_cvss=s.min_cvss))
        else:
            adapters.append(RSSAdapter(client, name=s.name, url=validate_webhook_url(s.url)))
    return adapters
