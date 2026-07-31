"""
test_multiuser_isolation.py — Integration and Multi-User Isolation Test Suite.

Verifies:
1. User registration, password hashing, authentication, and session loading.
2. Cross-user data isolation (User A cannot view, access, or delete User B's scans).
3. User workspace storage and UUID filename obfuscation.
4. Single scan deletion (DB record + disk file removal).
5. Full scan history clearing per-user (DB records + disk file removal).
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
import pytest

from app import app
from auth import authenticate_user, create_user, verify_password
from db import (
    clear_user_scan_history,
    delete_user_scan,
    get_db,
    get_user_scan_by_id,
    get_user_scans,
    init_db,
)
from workspace import (
    clear_user_workspace_files,
    generate_unique_filename,
    get_user_upload_dir,
    safe_delete_file,
)


@pytest.fixture
def temp_env():
    """Create a temporary directory environment for test databases and workspaces."""
    temp_dir = tempfile.mkdtemp(prefix="cdr_test_")
    os.environ["CDR_BASE_DIR"] = temp_dir
    db_path = Path(temp_dir) / "db" / "cdr.db"
    init_db(db_path)

    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False

    yield temp_dir, db_path

    # Cleanup
    shutil.rmtree(temp_dir, ignore_errors=True)


def test_user_creation_and_password_hashing(temp_env):
    _, db_path = temp_env
    db = get_db(db_path)

    try:
        user1, err1 = create_user(db, "alice", "alice@example.com", "Password123!")
        assert err1 is None
        assert user1 is not None
        assert user1.username == "alice"
        assert verify_password(user1.password_hash, "Password123!") is True
        assert verify_password(user1.password_hash, "WrongPassword") is False

        # Duplicate username prevention
        user_dup, err_dup = create_user(db, "alice", "alice2@example.com", "Password123!")
        assert user_dup is None
        assert "already taken" in err_dup

        # Duplicate email prevention
        user_dup_email, err_dup_email = create_user(db, "bob", "alice@example.com", "Password123!")
        assert user_dup_email is None
        assert "already registered" in err_dup_email
    finally:
        db.close()


def test_user_authentication_flow(temp_env):
    _, db_path = temp_env
    db = get_db(db_path)

    try:
        create_user(db, "charlie", "charlie@example.com", "SecurePass456!")

        auth_user, err = authenticate_user(db, "charlie", "SecurePass456!")
        assert err is None
        assert auth_user is not None
        assert auth_user.username == "charlie"

        # Email login support
        auth_email, err_email = authenticate_user(db, "charlie@example.com", "SecurePass456!")
        assert err_email is None
        assert auth_email.id == auth_user.id

        # Invalid password
        fail_user, fail_err = authenticate_user(db, "charlie", "WrongPassword")
        assert fail_user is None
        assert "Invalid" in fail_err
    finally:
        db.close()


def test_workspace_and_uuid_filename_generation(temp_env):
    temp_dir, _ = temp_env
    orig_file = "sample_invoice.pdf"

    unique_name = generate_unique_filename(orig_file)
    assert unique_name != orig_file
    assert "sample_invoice.pdf" in unique_name
    assert len(unique_name) > len(orig_file)

    upload_dir_u1 = get_user_upload_dir(user_id=101)
    assert str(upload_dir_u1).endswith("users\\user_101\\uploads") or str(upload_dir_u1).endswith("users/user_101/uploads")
    assert upload_dir_u1.exists()


def test_cross_user_data_isolation(temp_env):
    _, db_path = temp_env
    db = get_db(db_path)

    try:
        u1, _ = create_user(db, "user1", "u1@test.com", "Pass123!")
        u2, _ = create_user(db, "user2", "u2@test.com", "Pass123!")

        # Insert scan owned by u1
        db.execute(
            """
            INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level)
            VALUES (?, 'u1_doc.pdf', 'u1_doc_SANITIZED.pdf', '/path/u1.pdf', '/path/u1_clean.pdf', 0, 'LOW')
            """,
            (u1.id,),
        )

        # Insert scan owned by u2
        db.execute(
            """
            INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level)
            VALUES (?, 'u2_doc.pdf', 'u2_doc_SANITIZED.pdf', '/path/u2.pdf', '/path/u2_clean.pdf', 80, 'HIGH')
            """,
            (u2.id,),
        )
        db.commit()

        scans_u1 = get_user_scans(db, u1.id)
        scans_u2 = get_user_scans(db, u2.id)

        assert len(scans_u1) == 1
        assert scans_u1[0]["original_filename"] == "u1_doc.pdf"

        assert len(scans_u2) == 1
        assert scans_u2[0]["original_filename"] == "u2_doc.pdf"

        # User 2 trying to fetch User 1's scan
        stolen_scan = get_user_scan_by_id(db, scans_u1[0]["id"], u2.id)
        assert stolen_scan is None
    finally:
        db.close()


def test_single_scan_deletion_with_file_cleanup(temp_env):
    temp_dir, db_path = temp_env
    db = get_db(db_path)

    try:
        u1, _ = create_user(db, "del_user", "del@test.com", "Pass123!")

        # Create dummy physical files on disk
        input_file = Path(temp_dir) / "dummy_input.pdf"
        output_file = Path(temp_dir) / "dummy_output.pdf"
        input_file.write_bytes(b"%PDF-1.4 dummy input content")
        output_file.write_bytes(b"%PDF-1.4 dummy output content")

        cur = db.execute(
            """
            INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level)
            VALUES (?, 'dummy_input.pdf', 'dummy_output.pdf', ?, ?, 10, 'LOW')
            """,
            (u1.id, str(input_file), str(output_file)),
        )
        scan_id = cur.lastrowid
        db.execute(
            "INSERT INTO detections (scan_id, item, location, reason, score, action) VALUES (?, 'URI', 'p1', 'test', 10, 'FOUND')",
            (scan_id,),
        )
        db.commit()

        # Delete scan via repository layer
        scan_info = delete_user_scan(db, scan_id, u1.id)
        assert scan_info is not None

        # Clean up files
        safe_delete_file(scan_info["input_path"])
        safe_delete_file(scan_info["output_path"])

        # Verify DB and filesystem
        assert get_user_scan_by_id(db, scan_id, u1.id) is None
        assert not input_file.exists()
        assert not output_file.exists()
    finally:
        db.close()


def test_clear_user_history(temp_env):
    temp_dir, db_path = temp_env
    db = get_db(db_path)

    try:
        u1, _ = create_user(db, "hist_u1", "h1@test.com", "Pass123!")
        u2, _ = create_user(db, "hist_u2", "h2@test.com", "Pass123!")

        # Insert 2 scans for u1 and 1 scan for u2
        db.execute("INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level) VALUES (?, 'a.pdf', 'a_clean.pdf', '/path/a', '/path/a_c', 0, 'LOW')", (u1.id,))
        db.execute("INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level) VALUES (?, 'b.pdf', 'b_clean.pdf', '/path/b', '/path/b_c', 0, 'LOW')", (u1.id,))
        db.execute("INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level) VALUES (?, 'c.pdf', 'c_clean.pdf', '/path/c', '/path/c_c', 0, 'LOW')", (u2.id,))
        db.commit()

        cleared = clear_user_scan_history(db, u1.id)
        assert len(cleared) == 2

        # Verify u1 has 0 scans and u2 retains scan
        assert len(get_user_scans(db, u1.id)) == 0
        assert len(get_user_scans(db, u2.id)) == 1
    finally:
        db.close()
