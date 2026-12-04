"""Parsers de lockfiles/manifestos e casamento de CVEs com as dependências."""

from __future__ import annotations

import json
import logging
import os
import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from cve_agent.models import NormalizedCVE, PackageRef
from cve_agent.scanner.versions import is_affected

log = logging.getLogger(__name__)
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "vendor", "target", "dist", "__pycache__"}
MAX_DEPTH = 4
MAX_FILE_BYTES = 20 * 1024 * 1024


def parse_package_lock(text: str) -> list[PackageRef]:
    data = json.loads(text)
    out: list[PackageRef] = []
    if "packages" in data:
        for key, val in data["packages"].items():
            if not key or val.get("link") or not val.get("version"):
                continue
            name = val.get("name") or key.rsplit("node_modules/", 1)[-1]
            out.append(PackageRef(ecosystem="npm", name=name, version=val["version"]))
        return out

    def walk(deps: dict[str, Any]) -> None:
        for name, val in deps.items():
            if val.get("version"):
                out.append(PackageRef(ecosystem="npm", name=name, version=val["version"]))
            walk(val.get("dependencies", {}))

    walk(data.get("dependencies", {}))
    return out


def parse_yarn_lock(text: str) -> list[PackageRef]:
    out: list[PackageRef] = []
    names: list[str] = []
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#") and line.endswith(":"):
            names = []
            for part in line[:-1].split(","):
                spec = part.strip().strip('"')
                if "@" in spec[1:]:
                    names.append(spec.rsplit("@", 1)[0])
        elif names:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                out.extend(
                    PackageRef(ecosystem="npm", name=n, version=m.group(1))
                    for n in dict.fromkeys(names)
                )
                names = []
    return out


def parse_pnpm_lock(text: str) -> list[PackageRef]:
    data = yaml.safe_load(text) or {}
    out: list[PackageRef] = []
    for key in data.get("packages") or {}:
        spec = re.sub(r"\(.*$", "", str(key)).lstrip("/")
        if "@" in spec[1:]:
            name, version = spec.rsplit("@", 1)
            out.append(PackageRef(ecosystem="npm", name=name, version=version))
    return out


def parse_requirements(text: str) -> list[PackageRef]:
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#\\]+)", line)
        if m:
            out.append(PackageRef(ecosystem="PyPI", name=m.group(1), version=m.group(2)))
    return out


def parse_toml_packages(
    text: str, ecosystem: str, require_source: bool = False
) -> list[PackageRef]:
    data = tomllib.loads(text)
    return [
        PackageRef(ecosystem=ecosystem, name=p["name"], version=p["version"])
        for p in data.get("package", [])
        if p.get("name") and p.get("version") and (not require_source or p.get("source"))
    ]


def parse_go_mod(text: str) -> list[PackageRef]:
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//")[0].strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        spec = (
            line[len("require ") :] if line.startswith("require ") else (line if in_block else "")
        )
        parts = spec.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            out.append(PackageRef(ecosystem="Go", name=parts[0], version=parts[1]))
    return out


PARSERS: dict[str, Callable[[str], list[PackageRef]]] = {
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "requirements.txt": parse_requirements,
    "poetry.lock": lambda t: parse_toml_packages(t, "PyPI"),
    "uv.lock": lambda t: parse_toml_packages(t, "PyPI"),
    "Cargo.lock": lambda t: parse_toml_packages(t, "crates.io", require_source=True),
    "go.mod": parse_go_mod,
}


def discover_packages(repo_path: Path | str) -> list[PackageRef]:
    root = Path(repo_path)
    found: dict[tuple[str, str, str], PackageRef] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).relative_to(root).parts)
        dirnames[:] = [] if depth >= MAX_DEPTH else [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            parser = PARSERS.get(fn)
            path = Path(dirpath) / fn
            if parser is None:
                continue
            try:  # symlink quebrado/arquivo ilegível/corrompido não derruba o scan (QA F1)
                if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                    continue
                for p in parser(path.read_text(errors="replace")):
                    found[(p.ecosystem, p.name, p.version)] = p
            except Exception as exc:
                log.warning("falha ao parsear %s: %s", path, type(exc).__name__)
    return list(found.values())


def _norm(name: str, ecosystem: str = "") -> str:
    """PyPI normaliza -_. (PEP 503); em npm/Go/crates `a.b` e `a-b` são pacotes distintos."""
    if ecosystem.lower() == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def match_cve(cve: NormalizedCVE, packages: list[PackageRef]) -> list[str]:
    matches: list[str] = []
    for ap in cve.affected_packages:
        eco = str(ap.get("ecosystem", ""))
        raw_name = str(ap.get("name", ""))
        ranges = [str(r) for r in ap.get("ranges") or []]
        for p in packages:
            if _norm(p.name, p.ecosystem) != _norm(raw_name, p.ecosystem):
                continue
            if eco != "cpe" and eco.lower() != p.ecosystem.lower():
                continue
            if is_affected(p.version, ranges):
                tag = f"{p.ecosystem}:{p.name}@{p.version}"
                if ranges:
                    tag += f" (vulnerável: {' | '.join(ranges)})"
                if eco == "cpe":
                    tag += " [correspondência por nome/CPE]"
                if tag not in matches:
                    matches.append(tag)
    return matches


def discover_packages_at_ref(repo_path: Path | str, ref: str) -> list[PackageRef] | None:
    """Lê os lockfiles da `ref` (base_branch), não do working dir do usuário (Review M8).
    Retorna None se a ref não pôde ser lida."""
    from cve_agent.proc import run_cmd

    base = ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo_path)]
    listing = run_cmd([*base, "ls-tree", "-r", "--name-only", ref], timeout=60)
    if not listing.ok:
        return None
    found: dict[tuple[str, str, str], PackageRef] = {}
    for rel in listing.stdout.splitlines():
        parts = Path(rel).parts
        parser = PARSERS.get(parts[-1])
        if parser is None or len(parts) > MAX_DEPTH + 1 or SKIP_DIRS & set(parts[:-1]):
            continue
        blob = run_cmd([*base, "show", f"{ref}:{rel}"], timeout=60)
        if not blob.ok or len(blob.stdout) > MAX_FILE_BYTES:
            continue
        try:
            for p in parser(blob.stdout):
                found[(p.ecosystem, p.name, p.version)] = p
        except Exception as exc:
            log.warning("falha ao parsear %s@%s: %s", rel, ref, type(exc).__name__)
    return list(found.values())
