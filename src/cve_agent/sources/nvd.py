"""Adapter NVD API 2.0 (CVEs modificadas desde `since`; janela máx. 120 dias)."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from cve_agent.models import NormalizedCVE
from cve_agent.sources.base import (
    FetchContext,
    VulnerabilitySourceAdapter,
    get_limited,
    parse_dt,
    severity_from_cvss,
)

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_PAGES = 10
_RANGE_KEYS = {
    "versionStartIncluding": ">=",
    "versionStartExcluding": ">",
    "versionEndIncluding": "<=",
    "versionEndExcluding": "<",
}


def _cpe_packages(cve: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if not m.get("vulnerable") or len(parts) < 6 or parts[2] != "a":
                    continue
                clauses = [f"{op}{m[k]}" for k, op in _RANGE_KEYS.items() if k in m]
                if not clauses and parts[5] not in ("*", "-"):
                    clauses = [f"=={parts[5]}"]
                out.append(
                    {
                        "ecosystem": "cpe",
                        "vendor": parts[3],
                        "name": parts[4],
                        "ranges": [",".join(clauses)] if clauses else [],
                    }
                )
    return out


def normalize(entry: dict[str, Any]) -> NormalizedCVE:
    cve = entry["cve"]
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score: float | None = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = cve.get("metrics", {}).get(key)
        if metrics:
            score = float(metrics[0]["cvssData"]["baseScore"])
            break
    return NormalizedCVE(
        cve_id=cve["id"],
        source="nvd",
        title=cve["id"],
        description=desc,
        severity=severity_from_cvss(score),
        cvss_score=score,
        affected_packages=_cpe_packages(cve),
        references=[r["url"] for r in cve.get("references", []) if r.get("url")],
        published_at=parse_dt(cve.get("published")),
    )


def _fmt(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000")


class NVDAdapter(VulnerabilitySourceAdapter):
    name = "nvd"

    def __init__(
        self, client: httpx.AsyncClient, min_cvss: float = 7.0, api_key: str | None = None
    ) -> None:
        super().__init__(client)
        self.min_cvss = min_cvss
        self.api_key = api_key or os.environ.get("NVD_API_KEY")

    async def fetch(self, ctx: FetchContext) -> list[NormalizedCVE]:
        now = datetime.now(UTC)
        start = max(ctx.since, now - timedelta(days=119))
        headers = {"apiKey": self.api_key} if self.api_key else {}
        out: list[NormalizedCVE] = []
        index = 0
        self.truncated = False
        for _ in range(MAX_PAGES):
            r = await get_limited(
                self.client,
                URL,
                headers=headers,
                params={
                    "lastModStartDate": _fmt(start),
                    "lastModEndDate": _fmt(now),
                    "resultsPerPage": PAGE,
                    "startIndex": index,
                },
            )
            body = r.json()
            for entry in body.get("vulnerabilities", []):
                cve = normalize(entry)
                if cve.cvss_score is not None and cve.cvss_score >= self.min_cvss:
                    out.append(cve)
            index += PAGE
            if index >= body.get("totalResults", 0):
                break
        else:
            self.truncated = True
        return out
