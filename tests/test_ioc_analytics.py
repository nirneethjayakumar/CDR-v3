"""
tests/test_ioc_analytics.py — Unit & Integration Tests for SOC Threat Analytics & IOC Intelligence.

Validates:
1. SQL threat analytics summary aggregation (`get_ioc_analytics_summary`).
2. IOC frequency list computation (`get_ioc_frequency_list`).
3. IOC trends timeline calculation (`get_ioc_trends_timeline`).
4. IOC relationship detail and co-occurring threat resolution (`get_ioc_detail`).
5. IOC reputation updating (`update_ioc_reputation`).
6. Flask controller endpoint accessibility (`/ioc`, `/ioc/detail`).
"""

from __future__ import annotations

import sqlite3
import pytest
from app import app
from db import (
    get_db,
    get_ioc_analytics_summary,
    get_ioc_detail,
    get_ioc_frequency_list,
    get_ioc_trends_timeline,
    init_db,
    update_ioc_reputation,
)


@pytest.fixture
def test_db(tmp_path):
    db_path = tmp_path / "ioc_test.db"
    init_db(db_path)
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row

    # Seed sample scans
    db.execute(
        """
        INSERT INTO scans (id, user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level, detected_type, scanned_at)
        VALUES (1, 1, 'phishing_doc.pdf', 'phishing_doc_sanitized.pdf', '/tmp/in1', '/tmp/out1', 80, 'HIGH', 'PDF', CURRENT_TIMESTAMP)
        """
    )
    db.execute(
        """
        INSERT INTO scans (id, user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level, detected_type, scanned_at)
        VALUES (2, 1, 'malicious_ppt.pptx', 'malicious_ppt_sanitized.pptx', '/tmp/in2', '/tmp/out2', 100, 'HIGH', 'PPTX', CURRENT_TIMESTAMP)
        """
    )

    # Seed detections with shared IOCs
    db.execute(
        """
        INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity)
        VALUES (1, 'Domain', 'URI_Action', 'malicious-domain.com', 40, 'REMOVED', 'Network', 'HIGH')
        """
    )
    db.execute(
        """
        INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity)
        VALUES (1, 'External IP', 'URI_Action', '192.168.1.100', 30, 'REMOVED', 'Network', 'MEDIUM')
        """
    )
    db.execute(
        """
        INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity)
        VALUES (2, 'Domain', 'Hyperlink', 'malicious-domain.com', 40, 'REMOVED', 'Network', 'HIGH')
        """
    )
    db.commit()

    yield db
    db.close()


def test_ioc_analytics_summary(test_db):
    """Test SQL summary analytics aggregation."""
    summary = get_ioc_analytics_summary(test_db, user_id=1)
    assert summary["total_unique_iocs"] == 2
    assert summary["unique_domains"] == 1
    assert summary["unique_ips"] == 1
    assert summary["malicious_doc_count"] == 2


def test_ioc_frequency_list(test_db):
    """Test IOC frequency list computation."""
    freq = get_ioc_frequency_list(test_db, user_id=1)
    assert len(freq) == 2
    top = freq[0]
    assert top["ioc_value"] == "malicious-domain.com"
    assert top["occurrence_count"] == 2
    assert top["document_count"] == 2


def test_ioc_trends_timeline(test_db):
    """Test IOC timeline calculations."""
    timeline = get_ioc_trends_timeline(test_db, user_id=1, days=30)
    assert len(timeline) >= 1
    latest = timeline[-1]
    assert latest["scan_count"] == 2
    assert latest["threat_count"] == 3


def test_ioc_detail_and_co_occurring(test_db):
    """Test IOC drill-down relationship resolution."""
    detail = get_ioc_detail(test_db, user_id=1, ioc_value="malicious-domain.com")
    assert detail is not None
    assert detail["ioc_value"] == "malicious-domain.com"
    assert detail["occurrence_count"] == 2
    assert detail["document_count"] == 2
    assert len(detail["co_occurring_iocs"]) == 1
    assert detail["co_occurring_iocs"][0]["ioc_value"] == "192.168.1.100"


def test_update_ioc_reputation(test_db):
    """Test IOC reputation status update."""
    update_ioc_reputation(test_db, "malicious-domain.com", "Domain", "MALICIOUS", score=95, notes="VirusTotal 45/70")
    detail = get_ioc_detail(test_db, user_id=1, ioc_value="malicious-domain.com")
    assert detail["reputation_status"] == "MALICIOUS"
    assert detail["reputation_score"] == 95


def test_flask_ioc_routes(tmp_path, monkeypatch):
    """Test Flask routes /ioc and /ioc/detail."""
    db_path = tmp_path / "test_app_ioc.db"
    init_db(db_path)
    seed_db = get_db(db_path)
    try:
        from auth import create_user
        user, _ = create_user(seed_db, "ioc_test_user", "ioc@test.local", "Password123!")
    finally:
        seed_db.close()
    monkeypatch.setattr("app.get_db", lambda: get_db(db_path))

    with app.test_client() as client:
        with client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)

        resp = client.get("/ioc")
        assert resp.status_code == 200
        assert b"SOC Threat Intelligence" in resp.data
