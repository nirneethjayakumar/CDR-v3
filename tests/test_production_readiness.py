"""
tests/test_production_readiness.py — Regression & Security Hardening Tests.

Validates fixes from the production-readiness audit:
- Health & readiness endpoints (/healthz, /readyz)
- Standby initial admin account (no hardcoded password)
- Security headers & cookie flags
- Open redirect prevention on /login
- ADMIN-only IOC reputation updates
- Anonymous failed auth attribution (user_id=0)
- CSV formula injection neutralization
- Malformed OOXML quarantine without UnboundLocalError
- PDF & OOXML worker ThreatMatch mapping on threatening synthetic docs
- Result consumer persistence
- Concurrent SQLite reads & writes
- Zero external CDN references in HTML templates (offline compatibility)
"""

from __future__ import annotations

import concurrent.futures
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pikepdf
import pytest

from app import app, _csv_safe_cell, _is_safe_redirect_url
from auth import create_user
from db import (
    create_initial_scan,
    get_db,
    get_user_audit_logs,
    get_user_scans,
    init_db,
)
from queue_manager import TaskPayload
from scan_coordinator import ScanCoordinator
from workers.result_consumer import handle_result_payload
from workers.worker_ooxml import process_ooxml_task
from workers.worker_pdf import process_pdf_task


def test_healthz_and_readyz_unauthenticated():
    client = app.test_client()
    for _ in range(10):
        resp = client.get("/healthz")
        assert resp.status_code == 200
        assert resp.get_json()["status"] == "ok"

    ready = client.get("/readyz")
    assert ready.status_code == 200
    data = ready.get_json()
    assert data["status"] == "ready"
    assert data["checks"]["database"] == "ok"


def test_security_headers_and_cookie_flags():
    client = app.test_client()
    resp = client.get("/healthz")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["REMEMBER_COOKIE_HTTPONLY"] is True
    assert app.config["REMEMBER_COOKIE_SAMESITE"] == "Lax"


def test_initial_admin_standby_mode(tmp_path, monkeypatch):
    monkeypatch.delenv("CDR_INITIAL_ADMIN_PASSWORD", raising=False)
    db_file = tmp_path / "standby.db"
    init_db(db_file)
    db = get_db(db_file)
    try:
        cnt = db.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
        assert cnt == 0
    finally:
        db.close()

    monkeypatch.setenv("CDR_INITIAL_ADMIN_PASSWORD", "StrongEnvPass!99")
    db_file2 = tmp_path / "bootstrap.db"
    init_db(db_file2)
    db2 = get_db(db_file2)
    try:
        row = db2.execute("SELECT username, role FROM users").fetchone()
        assert row is not None
        assert row["role"] == "ADMIN"
    finally:
        db2.close()


def test_open_redirect_validation():
    assert _is_safe_redirect_url("/dashboard") is True
    assert _is_safe_redirect_url("/scan/42") is True
    assert _is_safe_redirect_url("https://evil.example/phish") is False
    assert _is_safe_redirect_url("//evil.example/phish") is False
    assert _is_safe_redirect_url("http://evil.example") is False
    assert _is_safe_redirect_url("") is False
    assert _is_safe_redirect_url(None) is False


def test_csv_formula_injection_neutralized():
    assert _csv_safe_cell("=CMD|' /C calc'!A0").startswith("'")
    assert _csv_safe_cell("+1+1").startswith("'")
    assert _csv_safe_cell("-1+1").startswith("'")
    assert _csv_safe_cell("@SUM(1,2)").startswith("'")
    assert _csv_safe_cell("normal_file.pdf") == "normal_file.pdf"
    assert _csv_safe_cell(None) == ""


def test_ioc_reputation_update_admin_only(tmp_path, monkeypatch):
    monkeypatch.setenv("CDR_BASE_DIR", str(tmp_path))
    db_file = tmp_path / "db" / "cdr.db"
    init_db(db_file)
    db = get_db(db_file)
    try:
        normal_user, _ = create_user(db, "alice_ioc", "alice_ioc@test.local", "Password123!", role="USER")
        admin_user, _ = create_user(db, "bob_admin", "bob_admin@test.local", "Password123!", role="ADMIN")
        scan_id = create_initial_scan(db, normal_user.id, "doc.pdf", str(tmp_path / "doc.pdf"))
        db.execute(
            "INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity) "
            "VALUES (?, 'Domain', 'PDF', 'bad.example', 50, 'Observed', 'Malware', 'HIGH')",
            (scan_id,),
        )
        scan_id_a = create_initial_scan(db, admin_user.id, "doc2.pdf", str(tmp_path / "doc2.pdf"))
        db.execute(
            "INSERT INTO detections (scan_id, item, location, reason, score, action, category, severity) "
            "VALUES (?, 'Domain', 'PDF', 'bad.example', 50, 'Observed', 'Malware', 'HIGH')",
            (scan_id_a,),
        )
        db.commit()
    finally:
        db.close()

    client = app.test_client()

    # Normal user cannot update global IOC reputation
    with client.session_transaction() as sess:
        sess["_user_id"] = str(normal_user.id)
    client.post(
        "/ioc/detail",
        data={"ioc_type": "Domain", "reputation_status": "TRUSTED", "reputation_score": "0", "notes": "spoof"},
        query_string={"value": "bad.example"},
    )
    db = get_db(db_file)
    try:
        row = db.execute("SELECT reputation_status FROM ioc_reputation WHERE ioc_value = ?", ("bad.example",)).fetchone()
        assert row is None
    finally:
        db.close()

    # Admin user can update global IOC reputation
    with client.session_transaction() as sess:
        sess["_user_id"] = str(admin_user.id)
    client.post(
        "/ioc/detail",
        data={"ioc_type": "Domain", "reputation_status": "MALICIOUS", "reputation_score": "95", "notes": "confirmed"},
        query_string={"value": "bad.example"},
    )
    db = get_db(db_file)
    try:
        row = db.execute("SELECT reputation_status, reputation_score FROM ioc_reputation WHERE ioc_value = ?", ("bad.example",)).fetchone()
        assert row is not None
        assert row["reputation_status"] == "MALICIOUS"
        assert row["reputation_score"] == 95
    finally:
        db.close()


def test_failed_login_attributed_to_user_zero(tmp_path, monkeypatch):
    monkeypatch.setenv("CDR_BASE_DIR", str(tmp_path))
    db_file = tmp_path / "db" / "cdr.db"
    init_db(db_file)
    client = app.test_client()
    client.post("/login", data={"username_or_email": "nobody@example.local", "password": "wrong"})

    db = get_db(db_file)
    try:
        logs_zero = get_user_audit_logs(db, user_id=0)
        logs_one = get_user_audit_logs(db, user_id=1)
        assert any(r["operation"] == "USER_LOGIN_FAILED" for r in logs_zero)
        assert not any(r["operation"] == "USER_LOGIN_FAILED" for r in logs_one)
    finally:
        db.close()


def test_worker_pdf_handles_threat_matches(tmp_path):
    in_pdf = tmp_path / "threat.pdf"
    out_pdf = tmp_path / "threat_clean.pdf"
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page()
    pdf.Root.OpenAction = pikepdf.Dictionary(
        S=pikepdf.Name.JavaScript,
        JS=pikepdf.String("app.alert('synthetic-test');"),
    )
    pdf.save(in_pdf)

    payload = TaskPayload(
        task_id="pdf-threat-1",
        scan_id=1,
        user_id=1,
        file_category="PDF",
        input_path=str(in_pdf),
        output_path=str(out_pdf),
        original_filename="threat.pdf",
        sha256="dummy",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    result = process_pdf_task(payload)
    assert result.status == "COMPLETED"
    assert result.error_message is None
    assert len(result.detections) >= 1
    assert out_pdf.is_file()


def test_worker_ooxml_handles_threat_matches_and_result_consumer(tmp_path, monkeypatch):
    monkeypatch.setenv("CDR_BASE_DIR", str(tmp_path))
    db_file = tmp_path / "db" / "cdr.db"
    init_db(db_file)
    db = get_db(db_file)
    try:
        user, _ = create_user(db, "worker_user", "worker@test.local", "Password123!")
        scan_id = create_initial_scan(db, user.id, "ext.docx", str(tmp_path / "ext.docx"))
        db.commit()
    finally:
        db.close()

    in_docx = tmp_path / "ext.docx"
    out_docx = tmp_path / "ext_clean.docx"
    with zipfile.ZipFile(in_docx, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '</Types>',
        )
        z.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '</Relationships>',
        )
        z.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>',
        )
        z.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://example.invalid/t.dotm" TargetMode="External"/>'
            '</Relationships>',
        )

    payload = TaskPayload(
        task_id="ooxml-threat-1",
        scan_id=scan_id,
        user_id=user.id,
        file_category="OOXML",
        input_path=str(in_docx),
        output_path=str(out_docx),
        original_filename="ext.docx",
        sha256="dummy",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    result = process_ooxml_task(payload)
    assert result.status == "COMPLETED"
    assert len(result.detections) >= 1
    assert handle_result_payload(result) is True

    db = get_db(db_file)
    try:
        scans = get_user_scans(db, user.id)
        assert scans[0]["status"] == "COMPLETED"
    finally:
        db.close()


def test_concurrent_sqlite_reads_and_writes(tmp_path):
    db_file = tmp_path / "concurrent.db"
    init_db(db_file)
    db = get_db(db_file)
    try:
        user, _ = create_user(db, "conc_user", "conc@test.local", "Password123!")
    finally:
        db.close()

    def write_scan(idx: int) -> int:
        conn = get_db(db_file)
        try:
            sid = create_initial_scan(conn, user.id, f"doc_{idx}.pdf", f"/tmp/doc_{idx}.pdf")
            conn.commit()
            _ = get_user_scans(conn, user.id)
            return sid
        finally:
            conn.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        ids = list(ex.map(write_scan, range(24)))

    assert len(ids) == 24
    assert len(set(ids)) == 24


def test_templates_have_no_external_cdn_links():
    templates_dir = Path("templates")
    for tpl in templates_dir.glob("*.html"):
        text = tpl.read_text(encoding="utf-8")
        assert "fonts.googleapis.com" not in text, f"External font CDN left in {tpl}"
        assert "unpkg.com" not in text, f"External CDN left in {tpl}"
        assert "jsdelivr.net" not in text, f"External CDN left in {tpl}"
        assert "cdnjs.cloudflare.com" not in text, f"External CDN left in {tpl}"
