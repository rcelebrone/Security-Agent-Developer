"""Busca rápida de usos de um termo (ripgrep, com fallback em Python)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from cve_agent.proc import run_cmd
from cve_agent.scanner.dependency import PARSERS, SKIP_DIRS

MAX_LINE = 200


def _rg(root: Path, term: str, limit: int) -> list[str]:
    cmd = ["rg", "--line-number", "--no-heading", "--fixed-strings", "--max-count", "3"]
    for d in SKIP_DIRS:
        cmd += ["-g", f"!{d}"]
    for f in PARSERS:
        cmd += ["-g", f"!{f}"]
    res = run_cmd([*cmd, "--", term, "."], cwd=root, timeout=60)
    return [ln[:MAX_LINE] for ln in res.stdout.splitlines()[:limit]]


def _py(root: Path, term: str, limit: int) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            path = Path(dirpath) / fn
            if fn in PARSERS or path.stat().st_size > 1_000_000:
                continue
            try:
                for i, line in enumerate(path.read_text().splitlines(), 1):
                    if term in line:
                        out.append(f"{path.relative_to(root)}:{i}:{line.strip()}"[:MAX_LINE])
                        break
            except (UnicodeDecodeError, OSError):
                continue
            if len(out) >= limit:
                return out
    return out


def find_usages(repo_path: Path | str, term: str, limit: int = 20) -> list[str]:
    root = Path(repo_path)
    return _rg(root, term, limit) if shutil.which("rg") else _py(root, term, limit)
