"""Adapter OSV.dev: consulta por pacotes (querybatch) e normaliza os detalhes."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from cve_agent.models import NormalizedCVE, PackageRef, Severity
from cve_agent.sources.base import (
    FetchContext,
    VulnerabilitySourceAdapter,
    canonical_id,
    meets_min_severity,
    parse_dt,
    parse_severity,
)

log = logging.getLogger(__name__)
BASE = "https://api.osv.dev/v1"


def _ranges_from_affected(aff: dict[str, Any]) -> tuple[list[str], list[str]]:
    ranges: list[str] = []
    fixed: list[str] = []
    for r in aff.get("ranges", []):
        if r.get("type") == "GIT":  # hashes de commit não são comparáveis a versões
            continue
        start: str | None = None
        for ev in r.get("events", []):
            if "introduced" in ev:
                start = ev["introduced"]
            elif "fixed" in ev:
                fixed.append(ev["fixed"])
                lo = f">={start}," if start and start != "0" else ""
                ranges.append(f"{lo}<{ev['fixed']}")
                start = None
            elif "last_affected" in ev:
                lo = f">={start}," if start and start != "0" else ""
                ranges.append(f"{lo}<={ev['last_affected']}")
                start = None
        if start is not None:
            ranges.append(f">={start}" if start != "0" else "")
    if not ranges:
        ranges = [f"=={v}" for v in aff.get("versions", [])]
    return [r for r in ranges if r], fixed


def normalize(data: dict[str, Any]) -> NormalizedCVE:
    aliases = list(data.get("aliases", []))
    packages: list[dict[str, Any]] = []
    for aff in data.get("affected", []):
        pkg = aff.get("package") or {}
        if not pkg.get("name"):
            continue
        ranges, fixed = _ranges_from_affected(aff)
        packages.append(
            {
                "ecosystem": pkg.get("ecosystem", ""),
                "name": pkg["name"],
                "ranges": ranges,
                "fixed": fixed,
            }
        )
    sev = parse_severity((data.get("database_specific") or {}).get("severity"))
    return NormalizedCVE(
        cve_id=canonical_id(data["id"], aliases),
        source="osv",
        title=data.get("summary") or data["id"],
        description=data.get("details") or data.get("summary") or "",
        severity=sev,
        cvss_score=None,
        affected_packages=packages,
        references=[r["url"] for r in data.get("references", []) if r.get("url")],
        published_at=parse_dt(data.get("published")),
    )


class OSVAdapter(VulnerabilitySourceAdapter):
    name = "osv"

    def __init__(self, client: httpx.AsyncClient, min_severity: str | None = None) -> None:
        super().__init__(client)
        self.min_severity = min_severity
        self._cache: dict[str, tuple[str, NormalizedCVE]] = {}

    async def fetch(self, ctx: FetchContext) -> list[NormalizedCVE]:
        unique = {(p.ecosystem, p.name, p.version): p for p in ctx.packages}
        pkgs: list[PackageRef] = list(unique.values())
        hits: dict[str, str] = {}
        for i in range(0, len(pkgs), 500):
            queries = [
                {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                for p in pkgs[i : i + 500]
            ]
            r = await self.client.post(f"{BASE}/querybatch", json={"queries": queries})
            r.raise_for_status()
            for res in r.json().get("results", []):
                for v in res.get("vulns") or []:
                    hits[v["id"]] = v.get("modified", "")
        sem = asyncio.Semaphore(8)

        async def get(vid: str) -> NormalizedCVE:
            cached = self._cache.get(vid)
            if cached and cached[0] == hits[vid]:
                return cached[1]
            async with sem:
                r = await self.client.get(f"{BASE}/vulns/{vid}")
            r.raise_for_status()
            cve = normalize(r.json())
            self._cache[vid] = (hits[vid], cve)
            return cve

        results = await asyncio.gather(*(get(v) for v in hits), return_exceptions=True)
        out: list[NormalizedCVE] = []
        for vid, res in zip(hits, results, strict=True):
            if isinstance(res, NormalizedCVE):
                # severidade desconhecida passa (não dá para saber); só descarta o sabidamente menor
                if (
                    self.min_severity
                    and res.severity != Severity.UNKNOWN
                    and not meets_min_severity(res.severity, self.min_severity)
                ):
                    continue
                out.append(res)
            else:
                log.warning("osv: falha ao obter %s: %s", vid, type(res).__name__)
        return out
