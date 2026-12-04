from datetime import UTC, datetime

from cve_agent.database import Database
from cve_agent.models import CVEStatus, NormalizedCVE, Severity


def cve(i="CVE-1"):
    return NormalizedCVE(
        cve_id=i,
        source="osv",
        title="t",
        description="d",
        severity=Severity.HIGH,
        cvss_score=8.1,
        published_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_upsert_is_idempotent_and_roundtrips():
    db = Database(":memory:")
    assert db.upsert_cve(cve()) is True
    assert db.upsert_cve(cve()) is False
    assert db.get_cve("CVE-1") == cve()


def test_dedup_by_cve_and_repo():
    db = Database(":memory:")
    assert not db.is_processed("CVE-1", "r")
    db.set_status("CVE-1", "r", CVEStatus.NOT_AFFECTED)
    assert db.is_processed("CVE-1", "r")
    assert not db.is_processed("CVE-1", "other")


def test_pending_approval_is_not_final():
    db = Database(":memory:")
    db.set_status("CVE-1", "r", CVEStatus.PENDING_APPROVAL)
    assert not db.is_processed("CVE-1", "r")


def test_status_update_keeps_pr_url():
    db = Database(":memory:")
    db.set_status("CVE-1", "r", CVEStatus.PR_OPEN, pr_url="https://pr/1")
    db.set_status("CVE-1", "r", CVEStatus.FIXED)
    assert db.list_processing()[0]["pr_url"] == "https://pr/1"
    assert db.status_counts() == {"FIXED": 1}


def test_cursor_and_persistence(tmp_path):
    path = tmp_path / "s.db"
    db = Database(path)
    db.set_cursor("osv", "abc")
    db.set_cursor("osv", "def")
    db.close()
    assert Database(path).get_cursor("osv") == "def"
    assert Database(path).get_cursor("nvd") is None
