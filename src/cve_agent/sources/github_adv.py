"""Adapter GitHub Advisory Database (REST /advisories)."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

import httpx

from cve_agent.models import NormalizedCVE
from cve_agent.sources.base import (
    FetchContext,
    VulnerabilitySourceAdapter,
    canonical_id,
    get_limited,
    meets_min_severity,
    parse_dt,
    parse_severity,
)

ECOSYSTEM_MAP = {
    "pip": "PyPI",
    "rust": "crates.io",
    "go": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "npm": "npm",
}
MAX_PAGES = 10


def _is_github_api(url: str) -> bool:
    u = urlparse(url)
    return u.scheme == "https" and u.hostname == "api.github.com"


def normalize(data: dict[str, Any]) -> NormalizedCVE:
    packages = []
    for v in data.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        if not pkg.get("name"):
            continue
        eco = str(pkg.get("ecosystem", ""))
        rng = (v.get("vulnerable_version_range") or "").replace(" ", "")
        fixed = v.get("first_patched_version")
        packages.append(
            {
                "ecosystem": ECOSYSTEM_MAP.get(eco.lower(), eco),
                "name": pkg["name"],
                "ranges": [rng] if rng else [],
                "fixed": [fixed] if fixed else [],
            }
        )
    score = (data.get("cvss") or {}).get("score")
    return NormalizedCVE(
        cve_id=canonical_id(data["ghsa_id"], [data["cve_id"]] if data.get("cve_id") else []),
        source="github_advisories",
        title=data.get("summary") or data["ghsa_id"],
        description=data.get("description") or data.get("summary") or "",
        severity=parse_severity(data.get("severity")),
        cvss_score=float(score) if score else None,
        affected_packages=packages,
        references=[data["html_url"]] if data.get("html_url") else [],
        published_at=parse_dt(data.get("published_at")),
    )


class GitHubAdvisoriesAdapter(VulnerabilitySourceAdapter):
    name = "github_advisories"

    def __init__(
        self, client: httpx.AsyncClient, min_severity: str = "HIGH", token: str | None = None
    ) -> None:
        super().__init__(client)
        self.min_severity = min_severity
        self.token = token or os.environ.get("GITHUB_TOKEN")

    async def fetch(self, ctx: FetchContext) -> list[NormalizedCVE]:
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        params: dict[str, str | int] | None = {
            "type": "reviewed",
            "per_page": 100,
            "updated": f">={ctx.since.strftime('%Y-%m-%dT%H:%M:%SZ')}",
        }
        url: str | None = "https://api.github.com/advisories"
        out: list[NormalizedCVE] = []
        self.truncated = False
        for _ in range(MAX_PAGES):
            if not url:
                break
            r = await get_limited(self.client, url, params=params, headers=headers)
            for item in r.json():
                cve = normalize(item)
                if meets_min_severity(cve.severity, self.min_severity):
                    out.append(cve)
            nxt = r.links.get("next")
            url, params = (nxt["url"], None) if nxt else (None, None)
            if url and not _is_github_api(url):  # nunca reenviar o token a outro host
                raise ValueError("link `next` aponta para fora de api.github.com")
        self.truncated = url is not None
        return out
