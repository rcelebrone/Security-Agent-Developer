"""Adapter genérico: RSS/Atom, JSON Feed e o JSON do CISA KEV."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

import httpx
from defusedxml import ElementTree

from cve_agent.models import NormalizedCVE, Severity
from cve_agent.sources.base import (
    CVE_RE,
    FetchContext,
    VulnerabilitySourceAdapter,
    get_limited,
    parse_dt,
)


def _mk(
    cve_id: str,
    source: str,
    title: str,
    desc: str,
    published: datetime,
    refs: list[str],
    packages: list[dict[str, Any]],
    severity: Severity,
) -> NormalizedCVE:
    return NormalizedCVE(
        cve_id=cve_id.upper(),
        source=source,
        title=title,
        description=desc,
        severity=severity,
        affected_packages=packages,
        references=refs,
        published_at=published,
    )


def parse_kev(data: dict[str, Any], source: str) -> list[NormalizedCVE]:
    out = []
    for v in data.get("vulnerabilities", []):
        if not v.get("cveID"):
            continue
        desc = " ".join(x for x in (v.get("shortDescription"), v.get("requiredAction")) if x)
        pkg = {
            "ecosystem": "cpe",
            "vendor": str(v.get("vendorProject", "")).lower(),
            "name": str(v.get("product", "")).lower(),
            "ranges": [],
        }
        out.append(
            _mk(
                v["cveID"],
                source,
                v.get("vulnerabilityName") or v["cveID"],
                desc,
                parse_dt(v.get("dateAdded")),
                [],
                [pkg],
                Severity.HIGH,
            )
        )  # KEV = explorada ativamente
    return out


def parse_json_feed(data: dict[str, Any], source: str) -> list[NormalizedCVE]:
    out = []
    for item in data.get("items", []):
        text = " ".join(str(item.get(k, "")) for k in ("title", "content_text", "summary"))
        m = CVE_RE.search(text)
        if m:
            out.append(
                _mk(
                    m.group(0),
                    source,
                    item.get("title") or m.group(0),
                    item.get("content_text") or item.get("summary") or "",
                    parse_dt(item.get("date_published")),
                    [item["url"]] if item.get("url") else [],
                    [],
                    Severity.UNKNOWN,
                )
            )
    return out


def parse_xml_feed(text: str, source: str) -> list[NormalizedCVE]:
    root = ElementTree.fromstring(text)
    out = []
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag not in ("item", "entry"):
            continue
        fields = {c.tag.rsplit("}", 1)[-1]: c for c in el}

        def txt(name: str, fields: dict[str, Any] = fields) -> str:
            return (fields[name].text or "").strip() if name in fields else ""

        title = txt("title")
        desc = txt("description") or txt("summary") or txt("content")
        m = CVE_RE.search(f"{title} {desc}")
        if not m:
            continue
        link = txt("link") or (fields["link"].get("href", "") if "link" in fields else "")
        out.append(
            _mk(
                m.group(0),
                source,
                title or m.group(0),
                desc,
                parse_dt(txt("pubDate") or txt("published") or txt("updated")),
                [link] if link else [],
                [],
                Severity.UNKNOWN,
            )
        )
    return out


class RSSAdapter(VulnerabilitySourceAdapter):
    def __init__(self, client: httpx.AsyncClient, name: str, url: str) -> None:
        super().__init__(client)
        self.name = f"rss:{name}"
        self.url = url

    async def fetch(self, ctx: FetchContext) -> list[NormalizedCVE]:
        r = await get_limited(self.client, self.url)
        body = r.text
        if body.lstrip().startswith("{"):
            data = json.loads(body)
            cves = (
                parse_kev(data, self.name)
                if "vulnerabilities" in data
                else parse_json_feed(data, self.name)
            )
        else:
            cves = parse_xml_feed(body, self.name)
        # feeds como o KEV só têm data (00:00Z): janela de 1 dia evita perder itens do mesmo dia
        floor = ctx.since - timedelta(days=1)
        return [c for c in cves if c.published_at >= floor]
