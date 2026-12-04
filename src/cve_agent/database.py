"""Persistência SQLite: CVEs vistas, estado por (cve, repo) e cursores das fontes."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cve_agent.models import CVEStatus, NormalizedCVE, Severity

SCHEMA_VERSION = 3

_MIGRATIONS: dict[int, str] = {
    1: """
    CREATE TABLE cves (
        cve_id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        severity TEXT NOT NULL,
        cvss_score REAL,
        payload TEXT NOT NULL,
        first_seen TEXT NOT NULL
    );
    CREATE TABLE processing (
        cve_id TEXT NOT NULL,
        repo TEXT NOT NULL,
        status TEXT NOT NULL,
        pr_url TEXT,
        detail TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (cve_id, repo)
    );
    CREATE TABLE source_cursor (
        source TEXT PRIMARY KEY,
        cursor TEXT NOT NULL
    );
    """,
    2: """
    CREATE TABLE approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cve_id TEXT NOT NULL,
        repo TEXT NOT NULL,
        action TEXT NOT NULL,
        rule TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        decided_at TEXT,
        decided_via TEXT
    );
    """,
    3: "ALTER TABLE processing ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;",
}


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):  # estado só do usuário (SEC-012)
                Path(path).parent.chmod(0o700)
        self._conn = sqlite3.connect(str(path), timeout=10)
        if str(path) != ":memory:":
            with contextlib.suppress(OSError):
                Path(path).chmod(0o600)
        self._conn.row_factory = sqlite3.Row
        self._migrate()

    def _migrate(self) -> None:
        current = self._conn.execute("PRAGMA user_version").fetchone()[0]
        for version in range(current + 1, SCHEMA_VERSION + 1):
            with self._tx() as conn:
                conn.executescript(_MIGRATIONS[version])
                conn.execute(f"PRAGMA user_version = {version}")

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self._conn
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def close(self) -> None:
        self._conn.close()

    # --- CVEs -------------------------------------------------------------
    def upsert_cve(self, cve: NormalizedCVE) -> bool:
        """Registra a CVE; retorna True se era nova."""
        with self._tx() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO cves VALUES (?,?,?,?,?,?)",
                (
                    cve.cve_id,
                    cve.source,
                    cve.severity.value,
                    cve.cvss_score,
                    cve.model_dump_json(),
                    _now(),
                ),
            )
            return cur.rowcount == 1

    def store_cve(self, cve: NormalizedCVE) -> tuple[bool, bool]:
        """Grava/mescla a CVE. Retorna (era_nova, pacotes_afetados_mudaram)."""
        old = self.get_cve(cve.cve_id)
        if old is None:
            self.upsert_cve(cve)
            return True, False
        merged = merge_cves(old, cve)
        if merged == old:
            return False, False
        with self._tx() as conn:
            conn.execute(
                "UPDATE cves SET severity=?, cvss_score=?, payload=? WHERE cve_id=?",
                (merged.severity.value, merged.cvss_score, merged.model_dump_json(), cve.cve_id),
            )
        return False, merged.affected_packages != old.affected_packages

    def all_cves(self) -> list[NormalizedCVE]:
        rows = self._conn.execute("SELECT payload FROM cves ORDER BY first_seen").fetchall()
        return [NormalizedCVE.model_validate_json(r["payload"]) for r in rows]

    def reset_not_affected(self, cve_id: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM processing WHERE cve_id=? AND status='NOT_AFFECTED'", (cve_id,)
            )

    def claim(self, cve_id: str, repo: str, stale_seconds: float = 7200) -> bool:
        """Reivindica atomicamente (cve, repo) para este processo/ciclo."""
        stale = (datetime.now(UTC) - timedelta(seconds=stale_seconds)).isoformat(timespec="seconds")
        with self._tx() as conn:
            cur = conn.execute(
                "INSERT INTO processing (cve_id, repo, status, updated_at, attempts)"
                " VALUES (?,?, 'IN_PROGRESS', ?, 0)"
                " ON CONFLICT(cve_id, repo) DO UPDATE SET status='IN_PROGRESS',"
                " updated_at=excluded.updated_at"
                " WHERE processing.status IN ('NEW','PENDING_APPROVAL','RETRY')"
                " OR (processing.status='IN_PROGRESS' AND processing.updated_at < ?)",
                (cve_id, repo, _now(), stale),
            )
            return cur.rowcount == 1

    def record_retry(self, cve_id: str, repo: str, detail: str, max_attempts: int = 3) -> CVEStatus:
        """Falha transitória: RETRY até max_attempts; depois FAILED definitivo."""
        with self._tx() as conn:
            conn.execute(
                "UPDATE processing SET attempts = attempts + 1 WHERE cve_id=? AND repo=?",
                (cve_id, repo),
            )
            row = conn.execute(
                "SELECT attempts FROM processing WHERE cve_id=? AND repo=?", (cve_id, repo)
            ).fetchone()
        attempts = int(row["attempts"]) if row else max_attempts
        status = CVEStatus.FAILED if attempts >= max_attempts else CVEStatus.RETRY
        self.set_status(
            cve_id, repo, status, detail=f"tentativa {attempts}/{max_attempts}: {detail}"
        )
        return status

    def get_cve(self, cve_id: str) -> NormalizedCVE | None:
        row = self._conn.execute("SELECT payload FROM cves WHERE cve_id=?", (cve_id,)).fetchone()
        return NormalizedCVE.model_validate_json(row["payload"]) if row else None

    # --- Estado por (cve, repo) --------------------------------------------
    def get_status(self, cve_id: str, repo: str) -> CVEStatus | None:
        row = self._conn.execute(
            "SELECT status FROM processing WHERE cve_id=? AND repo=?", (cve_id, repo)
        ).fetchone()
        return CVEStatus(row["status"]) if row else None

    def is_processed(self, cve_id: str, repo: str) -> bool:
        """Já analisada/tratada: qualquer estado diferente de NEW e PENDING_APPROVAL."""
        status = self.get_status(cve_id, repo)
        return status is not None and status not in (
            CVEStatus.NEW,
            CVEStatus.PENDING_APPROVAL,
            CVEStatus.RETRY,
            CVEStatus.IN_PROGRESS,
        )

    def set_status(
        self,
        cve_id: str,
        repo: str,
        status: CVEStatus,
        *,
        pr_url: str | None = None,
        detail: str | None = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO processing (cve_id, repo, status, pr_url, detail, updated_at)"
                " VALUES (?,?,?,?,?,?)"
                " ON CONFLICT(cve_id, repo) DO UPDATE SET status=excluded.status,"
                " pr_url=COALESCE(excluded.pr_url, processing.pr_url),"
                " detail=excluded.detail, updated_at=excluded.updated_at",
                (cve_id, repo, status.value, pr_url, detail, _now()),
            )

    def list_processing(self) -> list[sqlite3.Row]:
        return list(
            self._conn.execute(
                "SELECT cve_id, repo, status, pr_url, detail, updated_at"
                " FROM processing ORDER BY updated_at DESC"
            )
        )

    def status_counts(self) -> dict[str, int]:
        rows = self._conn.execute("SELECT status FROM processing").fetchall()
        return dict(Counter(r["status"] for r in rows))

    # --- Cursores ------------------------------------------------------------
    def get_cursor(self, source: str) -> str | None:
        row = self._conn.execute(
            "SELECT cursor FROM source_cursor WHERE source=?", (source,)
        ).fetchone()
        return str(row["cursor"]) if row else None

    def set_cursor(self, source: str, cursor: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO source_cursor VALUES (?,?)"
                " ON CONFLICT(source) DO UPDATE SET cursor=excluded.cursor",
                (source, cursor),
            )

    # --- Aprovações de permissão (T014) -----------------------------------------
    def create_approval(
        self, cve_id: str, repo: str, action: str, rule: str, expires_at: datetime
    ) -> int:
        with self._tx() as conn:
            cur = conn.execute(
                "INSERT INTO approvals (cve_id, repo, action, rule, status, created_at, expires_at)"
                " VALUES (?,?,?,?, 'pending', ?, ?)",
                (cve_id, repo, action, rule, _now(), expires_at.isoformat(timespec="seconds")),
            )
            return int(cur.lastrowid or 0)

    def get_approval(self, approval_id: int) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._conn.execute(
            "SELECT * FROM approvals WHERE id=?", (approval_id,)
        ).fetchone()
        return row

    def list_approvals(self, status: str | None = None) -> list[sqlite3.Row]:
        q = "SELECT * FROM approvals" + (" WHERE status=?" if status else "") + " ORDER BY id DESC"
        return list(self._conn.execute(q, (status,) if status else ()))

    def decide_approval(self, approval_id: int, approve: bool, via: str) -> bool:
        """Transição atômica pending→approved|denied; falha se já decidida ou expirada."""
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status=?, decided_at=?, decided_via=?"
                " WHERE id=? AND status='pending' AND expires_at > ?",
                ("approved" if approve else "denied", _now(), via, approval_id, _now()),
            )
            return cur.rowcount == 1

    def expire_approval(self, approval_id: int) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE approvals SET status='expired', decided_at=?, decided_via='timeout'"
                " WHERE id=? AND status='pending'",
                (_now(), approval_id),
            )

    def status_age_seconds(self, cve_id: str, repo: str) -> float | None:
        row = self._conn.execute(
            "SELECT updated_at FROM processing WHERE cve_id=? AND repo=?", (cve_id, repo)
        ).fetchone()
        if not row:
            return None
        return (datetime.now(UTC) - datetime.fromisoformat(row["updated_at"])).total_seconds()


def merge_cves(a: NormalizedCVE, b: NormalizedCVE) -> NormalizedCVE:
    """Une duas visões da mesma CVE (fontes diferentes): pacotes e referências em união."""
    pkgs = list(a.affected_packages)
    seen = {json.dumps(p, sort_keys=True) for p in pkgs}
    for p in b.affected_packages:
        key = json.dumps(p, sort_keys=True)
        if key not in seen:
            seen.add(key)
            pkgs.append(p)
    order = [Severity.UNKNOWN, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    sev = max(a.severity, b.severity, key=order.index)
    scores = [x for x in (a.cvss_score, b.cvss_score) if x is not None]
    return a.model_copy(
        update={
            "affected_packages": pkgs,
            "references": list(dict.fromkeys([*a.references, *b.references])),
            "severity": sev,
            "cvss_score": max(scores) if scores else None,
            "description": a.description
            if len(a.description) >= len(b.description)
            else b.description,
        }
    )
