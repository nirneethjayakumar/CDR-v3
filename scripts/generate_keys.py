"""
generate_keys.py — CLI Utility for Out-of-Band Key Pair Generation.

Generates an ECDSA P-256 key pair.
Saves the public key to keys/cdr_public_key.pem for verification,
and securely outputs the private key to stdout/specified path without committing it.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate_key_pair(output_dir: Path | None = None, write_default_pub: bool = True):
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    if write_default_pub:
        pub_path = Path("keys") / "cdr_public_key.pem"
        pub_path.parent.mkdir(parents=True, exist_ok=True)
        pub_path.write_text(pub_pem, encoding="utf-8")
        print(f"[+] Public key saved to {pub_path.resolve()}")

    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        priv_path = output_dir / "cdr_private_key.pem"
        pub_file = output_dir / "cdr_public_key.pem"

        priv_path.write_text(priv_pem, encoding="utf-8")
        pub_file.write_text(pub_pem, encoding="utf-8")
        print(f"[+] Private key written securely to {priv_path.resolve()}")
        print(f"[+] Public key written to {pub_file.resolve()}")

    print("\n========================================================")
    print("ECDSA P-256 PRIVATE KEY (DO NOT COMMIT TO REPOSITORY):")
    print("========================================================")
    print(priv_pem)
    print("========================================================")
    print("To enable document signing, set the private key in your environment:")
    print("  export CDR_PRIVATE_KEY_PEM=\"<PEM STRING ABOVE>\"")
    print("  OR set CDR_PRIVATE_KEY_PATH=\"/path/to/cdr_private_key.pem\"")
    print("========================================================\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate ECDSA P-256 signing key pair.")
    parser.add_argument("--out-dir", type=str, help="Directory path to save key files outside repository.")
    args = parser.parse_args()

    out_path = Path(args.out_dir) if args.out_dir else None
    generate_key_pair(output_dir=out_path)
