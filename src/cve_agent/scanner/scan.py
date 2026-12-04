"""Scanner de repositório: dependências afetadas + usos no código."""

from __future__ import annotations

from cve_agent.models import NormalizedCVE, PackageRef, RepoConfig, ScanResult
from cve_agent.scanner.code_search import find_usages
from cve_agent.scanner.dependency import discover_packages, match_cve


def scan_repo(
    repo: RepoConfig, cve: NormalizedCVE, packages: list[PackageRef] | None = None
) -> ScanResult:
    pkgs = discover_packages(repo.path) if packages is None else packages
    matches = match_cve(cve, pkgs)
    usages: list[str] = []
    if matches:
        names = {str(ap.get("name")) for ap in cve.affected_packages}
        for name in sorted(names):
            usages += find_usages(repo.path, name, limit=10)
    return ScanResult(
        cve_id=cve.cve_id,
        repo=repo.name,
        affected=bool(matches),
        matches=matches,
        usages=usages[:20],
    )
