import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from cve_agent.models import PackageRef, Severity
from cve_agent.sources.base import FetchContext, meets_min_severity, parse_dt
from cve_agent.sources.github_adv import GitHubAdvisoriesAdapter
from cve_agent.sources.nvd import NVDAdapter
from cve_agent.sources.osv import OSVAdapter
from cve_agent.sources.rss_custom import RSSAdapter

SINCE = datetime(2026, 1, 1, tzinfo=UTC)


def client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


OSV_VULN = {
    "id": "GHSA-aaaa-bbbb-cccc",
    "aliases": ["CVE-2026-4812"],
    "summary": "SSRF in axios",
    "details": "details",
    "published": "2026-02-01T00:00:00Z",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "axios"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.7.4"}]}],
        }
    ],
    "references": [{"url": "https://example.com/adv"}],
}


async def test_osv_querybatch_and_normalize():
    calls = {"detail": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/querybatch":
            body = json.loads(req.content)
            assert body["queries"][0]["package"] == {"name": "axios", "ecosystem": "npm"}
            return httpx.Response(
                200,
                json={
                    "results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "modified": "m1"}]}, {}]
                },
            )
        calls["detail"] += 1
        return httpx.Response(200, json=OSV_VULN)

    ad = OSVAdapter(client(handler))
    ctx = FetchContext(
        SINCE,
        [
            PackageRef(ecosystem="npm", name="axios", version="1.6.0"),
            PackageRef(ecosystem="npm", name="left-pad", version="1.0.0"),
        ],
    )
    out = await ad.fetch(ctx)
    assert out[0].cve_id == "CVE-2026-4812"
    assert out[0].severity == Severity.HIGH
    assert out[0].affected_packages[0]["ranges"] == ["<1.7.4"]
    assert out[0].affected_packages[0]["fixed"] == ["1.7.4"]
    await ad.fetch(ctx)  # cache por `modified`
    assert calls["detail"] == 1


async def test_osv_without_packages_makes_no_requests():
    def handler(req):
        raise AssertionError("não deveria chamar a API")

    assert await OSVAdapter(client(handler)).fetch(FetchContext(SINCE, [])) == []


GHSA_ITEM = {
    "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
    "cve_id": "CVE-2026-0001",
    "summary": "s",
    "description": "d",
    "severity": "high",
    "cvss": {"score": 8.1},
    "html_url": "https://github.com/advisories/x",
    "published_at": "2026-03-01T00:00:00Z",
    "vulnerabilities": [
        {
            "package": {"ecosystem": "pip", "name": "Django"},
            "vulnerable_version_range": ">= 4.0, < 4.2.5",
            "first_patched_version": "4.2.5",
        }
    ],
}


async def test_github_filters_by_min_severity_and_follows_pages():
    low = {**GHSA_ITEM, "ghsa_id": "GHSA-low", "cve_id": None, "severity": "low"}

    def handler(req: httpx.Request) -> httpx.Response:
        if "page2" in str(req.url):
            return httpx.Response(200, json=[low])
        return httpx.Response(
            200,
            json=[GHSA_ITEM],
            headers={"Link": '<https://api.github.com/advisories?page2=1>; rel="next"'},
        )

    out = await GitHubAdvisoriesAdapter(client(handler), min_severity="HIGH", token="t").fetch(
        FetchContext(SINCE)
    )
    assert [c.cve_id for c in out] == ["CVE-2026-0001"]
    pkg = out[0].affected_packages[0]
    assert pkg["ecosystem"] == "PyPI" and pkg["ranges"] == [">=4.0,<4.2.5"]


NVD_BODY = {
    "totalResults": 2,
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2026-9",
                "published": "2026-04-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "bad"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                                        "versionEndExcluding": "2.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://nvd/x"}],
            }
        },
        {
            "cve": {
                "id": "CVE-2026-10",
                "descriptions": [],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.0}}]},
            }
        },
    ],
}


async def test_nvd_min_cvss_and_cpe_ranges():
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen.update(req.url.params)
        return httpx.Response(200, json=NVD_BODY)

    out = await NVDAdapter(client(handler), min_cvss=7.0, api_key="k").fetch(
        FetchContext(datetime.now(UTC) - timedelta(days=400))
    )
    assert [c.cve_id for c in out] == ["CVE-2026-9"]
    assert out[0].severity == Severity.CRITICAL
    assert out[0].affected_packages == [
        {"ecosystem": "cpe", "vendor": "acme", "name": "widget", "ranges": ["<2.0"]}
    ]
    start = datetime.fromisoformat(seen["lastModStartDate"]).replace(tzinfo=UTC)
    assert datetime.now(UTC) - start < timedelta(days=120)  # janela máxima da NVD


KEV = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-77",
            "vendorProject": "Acme",
            "product": "Widget",
            "vulnerabilityName": "Widget RCE",
            "dateAdded": "2026-05-01",
            "shortDescription": "RCE",
            "requiredAction": "Patch",
        },
        {"cveID": "CVE-2020-1", "dateAdded": "2020-01-01"},
    ]
}


async def test_rss_adapter_kev_json_filters_by_date():
    ad = RSSAdapter(
        client(lambda r: httpx.Response(200, text=json.dumps(KEV))), "CISA KEV", "https://x"
    )
    out = await ad.fetch(FetchContext(SINCE))
    assert [c.cve_id for c in out] == ["CVE-2026-77"]
    assert out[0].source == "rss:CISA KEV" and out[0].severity == Severity.HIGH


RSS = """<?xml version="1.0"?><rss><channel>
<item><title>Advisory CVE-2026-0055 in foo</title><link>https://b/1</link>
<description>desc</description><pubDate>Mon, 02 Feb 2026 10:00:00 GMT</pubDate></item>
<item><title>No id here</title><description>x</description></item></channel></rss>"""
ATOM = """<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>CVE-2026-0056 bar</title>
<link href="https://b/2"/><summary>s</summary><updated>2026-02-03T00:00:00Z</updated></entry></feed>"""


@pytest.mark.parametrize(
    ("body", "cve_id", "link"),
    [(RSS, "CVE-2026-0055", "https://b/1"), (ATOM, "CVE-2026-0056", "https://b/2")],
)
async def test_rss_xml_feeds(body, cve_id, link):
    out = await RSSAdapter(
        client(lambda r: httpx.Response(200, text=body)), "blog", "https://x"
    ).fetch(FetchContext(SINCE))
    assert [(c.cve_id, c.references) for c in out] == [(cve_id, [link])]


async def test_rss_rejects_xml_entity_bomb():
    evil = (
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><rss>&b;</rss>'
    )
    ad = RSSAdapter(client(lambda r: httpx.Response(200, text=evil)), "evil", "https://x")
    with pytest.raises(Exception, match="(?i)entit|forbidden"):
        await ad.fetch(FetchContext(SINCE))


def test_helpers():
    assert meets_min_severity(Severity.CRITICAL, "HIGH")
    assert not meets_min_severity(Severity.LOW, "HIGH")
    assert parse_dt("Mon, 02 Feb 2026 10:00:00 GMT").year == 2026
    assert parse_dt("2026-01-01").tzinfo is not None
