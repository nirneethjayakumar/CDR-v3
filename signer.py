"""
signer.py — Public-Key Cryptographic Document Signing & Verification Module.

Uses ECDSA P-256 (secp256r1) with SHA-256 for standard public-key signatures.
Enforces zero hardcoded secrets: private key is loaded strictly from external environment
variables (CDR_PRIVATE_KEY_PEM / CDR_PRIVATE_KEY_PATH). If no private key is present,
the module automatically operates in graceful VERIFICATION-ONLY mode.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

logger = logging.getLogger(__name__)

ALGORITHM_NAME = "ECDSA-P256-SHA256"
DEFAULT_PUBLIC_KEY_PATH = Path("keys") / "cdr_public_key.pem"


class CDRSigner:
    """
    Public-key cryptographic signing and verification service for CDR sanitized documents.
    """

    def __init__(self) -> None:
        self.private_key: Optional[ec.EllipticCurvePrivateKey] = None
        self.public_key: Optional[ec.EllipticCurvePublicKey] = None
        self.can_sign: bool = False
        self.key_id: str = "UNKNOWN"

        self._load_keys()

    def _load_keys(self) -> None:
        """Attempt to load private and public keys from secure environment sources or disk."""
        # 1. Try loading private key from environment
        pem_bytes = None
        priv_pem_str = os.environ.get("CDR_PRIVATE_KEY_PEM")
        priv_path_str = os.environ.get("CDR_PRIVATE_KEY_PATH")

        if priv_pem_str:
            pem_bytes = priv_pem_str.encode("utf-8")
        elif priv_path_str and os.path.isfile(priv_path_str):
            try:
                pem_bytes = Path(priv_path_str).read_bytes()
            except OSError as exc:
                logger.warning("Failed to read private key path %s: %s", priv_path_str, exc)

        if pem_bytes:
            try:
                self.private_key = serialization.load_pem_private_key(
                    pem_bytes, password=None
                )
                if isinstance(self.private_key, ec.EllipticCurvePrivateKey):
                    self.public_key = self.private_key.public_key()
                    self.can_sign = True
                    logger.info("Loaded private key successfully. Cryptographic signing ENABLED.")
            except Exception as exc:
                logger.error("Failed to parse private key: %s. Signing disabled.", exc)

        # 2. If private key not loaded, try loading public key for verification-only mode
        if self.public_key is None:
            pub_pem_str = os.environ.get("CDR_PUBLIC_KEY_PEM")
            pub_path_str = os.environ.get("CDR_PUBLIC_KEY_PATH") or str(DEFAULT_PUBLIC_KEY_PATH)

            pub_bytes = None
            if pub_pem_str:
                pub_bytes = pub_pem_str.encode("utf-8")
            elif pub_path_str and os.path.isfile(pub_path_str):
                try:
                    pub_bytes = Path(pub_path_str).read_bytes()
                except OSError as exc:
                    logger.debug("Public key file not found at %s: %s", pub_path_str, exc)

            if pub_bytes:
                try:
                    self.public_key = serialization.load_pem_public_key(pub_bytes)
                    logger.info("Loaded public key for verification. Operating in VERIFICATION-ONLY mode.")
                except Exception as exc:
                    logger.warning("Failed to parse public key: %s", exc)

        if not self.can_sign:
            logger.info("No private key configured. System operating in VERIFICATION-ONLY mode.")

        if self.public_key:
            self.key_id = self.compute_public_key_fingerprint(self.public_key)

    @staticmethod
    def compute_public_key_fingerprint(pub_key: ec.EllipticCurvePublicKey) -> str:
        """Compute a SHA-256 fingerprint ID for a public key."""
        der_bytes = pub_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        digest = hashlib.sha256(der_bytes).hexdigest()[:16].upper()
        return f"KEY-{digest}"

    def export_public_key_pem(self) -> Optional[str]:
        """Return public key as a PEM formatted string if available."""
        if not self.public_key:
            return None
        pem_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return pem_bytes.decode("utf-8")

    def sign_hash(self, sha256_hex: str) -> dict[str, Any]:
        """
        Sign a SHA-256 digest hex string. Returns dictionary containing signature status and b64 signature.
        """
        signed_at = datetime.now(timezone.utc).isoformat()

        if not self.can_sign or not self.private_key:
            return {
                "status": "UNSIGNED_NO_KEY",
                "signature_b64": None,
                "algorithm": ALGORITHM_NAME,
                "key_id": self.key_id,
                "signed_at": signed_at,
            }

        try:
            signature_bytes = self.private_key.sign(
                sha256_hex.encode("utf-8"),
                ec.ECDSA(hashes.SHA256()),
            )
            sig_b64 = base64.b64encode(signature_bytes).decode("ascii")
            return {
                "status": "VALID",
                "signature_b64": sig_b64,
                "algorithm": ALGORITHM_NAME,
                "key_id": self.key_id,
                "signed_at": signed_at,
            }
        except Exception as exc:
            logger.exception("Failed to generate digital signature: %s", exc)
            return {
                "status": "SIGNING_FAILED",
                "signature_b64": None,
                "algorithm": ALGORITHM_NAME,
                "key_id": self.key_id,
                "signed_at": signed_at,
            }

    def verify_signature(
        self,
        sha256_hex: str,
        signature_b64: Optional[str],
        public_key_pem: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Verify a document SHA-256 digest against a base64 encoded ECDSA signature.
        """
        if not signature_b64:
            return {
                "valid": False,
                "reason": "NO_SIGNATURE",
                "message": "No digital signature recorded for this document.",
                "key_id": self.key_id,
                "algorithm": ALGORITHM_NAME,
            }

        target_pub_key = self.public_key

        if public_key_pem:
            try:
                target_pub_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
            except Exception as exc:
                return {
                    "valid": False,
                    "reason": "INVALID_PUBLIC_KEY",
                    "message": f"Provided public key is invalid: {exc}",
                    "key_id": "UNKNOWN",
                    "algorithm": ALGORITHM_NAME,
                }

        if not target_pub_key:
            return {
                "valid": False,
                "reason": "MISSING_PUBLIC_KEY",
                "message": "Public key unavailable to verify signature.",
                "key_id": "UNKNOWN",
                "algorithm": ALGORITHM_NAME,
            }

        try:
            sig_bytes = base64.b64decode(signature_b64)
            target_pub_key.verify(
                sig_bytes,
                sha256_hex.encode("utf-8"),
                ec.ECDSA(hashes.SHA256()),
            )
            key_id = self.compute_public_key_fingerprint(target_pub_key)
            return {
                "valid": True,
                "reason": "VERIFIED",
                "message": "Authentic: Signature is valid and matches document content.",
                "key_id": key_id,
                "algorithm": ALGORITHM_NAME,
            }
        except InvalidSignature:
            return {
                "valid": False,
                "reason": "INVALID_SIGNATURE",
                "message": "Verification failed: Signature does not match document content or key.",
                "key_id": self.compute_public_key_fingerprint(target_pub_key),
                "algorithm": ALGORITHM_NAME,
            }
        except Exception as exc:
            return {
                "valid": False,
                "reason": "ERROR",
                "message": f"Signature verification error: {exc}",
                "key_id": "UNKNOWN",
                "algorithm": ALGORITHM_NAME,
            }


# Singleton instance
signer = CDRSigner()
