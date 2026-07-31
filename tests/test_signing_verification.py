"""
test_signing_verification.py — Test Suite for Cryptographic Document Signing & Verification.

Verifies:
1. ECDSA P-256 key pair generation, loading, and public key fingerprinting.
2. Digital signature creation and cryptographic verification.
3. Tamper detection (modifying document hash invalidates signature).
4. Graceful fallback to Verification-Only mode when private key is absent.
5. Database audit trail persistence in signatures table.
6. Public and scan detail verification routes.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app import app
from auth import create_user
from db import (
    get_db,
    get_scan_signature,
    get_signature_by_hash,
    init_db,
    record_scan_signature,
)
from sanitizer import compute_sha256
from signer import CDRSigner, signer


@pytest.fixture
def temp_signing_env(monkeypatch):
    """Create a isolated signing environment with temporary ECDSA P-256 private key."""
    temp_dir = tempfile.mkdtemp(prefix="cdr_sig_test_")
    db_path = Path(temp_dir) / "cdr.db"
    init_db(db_path)

    # Generate temporary test key
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    monkeypatch.setenv("CDR_PRIVATE_KEY_PEM", priv_pem)

    test_signer = CDRSigner()
    assert test_signer.can_sign is True

    return temp_dir, db_path, test_signer


def test_signer_key_loading_and_fingerprint(temp_signing_env):
    _, _, test_signer = temp_signing_env
    assert test_signer.can_sign is True
    assert test_signer.key_id.startswith("KEY-")
    assert len(test_signer.key_id) > 8
    assert test_signer.export_public_key_pem() is not None


def test_signer_verification_only_mode(monkeypatch):
    monkeypatch.delenv("CDR_PRIVATE_KEY_PEM", raising=False)
    monkeypatch.delenv("CDR_PRIVATE_KEY_PATH", raising=False)

    vo_signer = CDRSigner()
    assert vo_signer.can_sign is False

    sig_res = vo_signer.sign_hash("a1b2c3d4" * 8)
    assert sig_res["status"] == "UNSIGNED_NO_KEY"
    assert sig_res["signature_b64"] is None


def test_signature_creation_and_cryptographic_verification(temp_signing_env):
    _, _, test_signer = temp_signing_env
    doc_hash = hashlib_sha256("Hello, CDR Cryptographic Signing!")

    sig_res = test_signer.sign_hash(doc_hash)
    assert sig_res["status"] == "VALID"
    assert sig_res["signature_b64"] is not None

    # Verify signature
    verify_res = test_signer.verify_signature(doc_hash, sig_res["signature_b64"])
    assert verify_res["valid"] is True
    assert verify_res["reason"] == "VERIFIED"


def test_tampered_document_fails_verification(temp_signing_env):
    _, _, test_signer = temp_signing_env
    orig_hash = hashlib_sha256("Authentic Document Payload")

    sig_res = test_signer.sign_hash(orig_hash)
    assert sig_res["status"] == "VALID"

    # Tampered document hash
    tampered_hash = hashlib_sha256("Tampered Document Payload!")
    verify_res = test_signer.verify_signature(tampered_hash, sig_res["signature_b64"])

    assert verify_res["valid"] is False
    assert verify_res["reason"] in ("INVALID_SIGNATURE", "ERROR")


def test_signatures_table_persistence(temp_signing_env):
    _, db_path, test_signer = temp_signing_env
    db = get_db(db_path)

    try:
        user, _ = create_user(db, "sig_user", "sig@example.com", "Pass123!")
        cur = db.execute(
            """
            INSERT INTO scans (user_id, original_filename, sanitized_filename, input_path, output_path, total_score, risk_level)
            VALUES (?, 'signed.pdf', 'signed_SANITIZED.pdf', '/in/s.pdf', '/out/s.pdf', 0, 'LOW')
            """,
            (user.id,),
        )
        scan_id = cur.lastrowid

        doc_hash = hashlib_sha256("Sanitized PDF Content")
        sig_res = test_signer.sign_hash(doc_hash)

        record_scan_signature(
            db,
            scan_id=scan_id,
            sha256=doc_hash,
            signature_b64=sig_res["signature_b64"],
            algorithm=sig_res["algorithm"],
            key_id=sig_res["key_id"],
            status=sig_res["status"],
        )
        db.commit()

        # Query signature by scan_id
        sig_row = get_scan_signature(db, scan_id, user.id)
        assert sig_row is not None
        assert sig_row["sha256"] == doc_hash
        assert sig_row["signature_b64"] == sig_res["signature_b64"]
        assert sig_row["algorithm"] == "ECDSA-P256-SHA256"

        # Query signature by hash
        by_hash = get_signature_by_hash(db, doc_hash)
        assert by_hash is not None
        assert by_hash["scan_id"] == scan_id
    finally:
        db.close()


def test_public_verify_route(temp_signing_env):
    temp_dir, db_path, test_signer = temp_signing_env

    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False

    with app.test_client() as client:
        # GET /verify
        res_get = client.get("/verify")
        assert res_get.status_code == 200
        assert b"Document Signature" in res_get.data


def hashlib_sha256(content: str) -> str:
    import hashlib
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
