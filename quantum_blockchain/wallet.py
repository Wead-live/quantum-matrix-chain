"""Wallet helpers backed by crypto-agile NIST PQC signatures (FIPS 204 ML-DSA + FIPS 205 SLH-DSA)."""

from __future__ import annotations

import base64
import hashlib
from typing import Dict, Optional

from quantum_chain.pqc import (
    detect_algorithm_from_pk_len,
    detect_algorithm_from_pk_sig_len,
    generate_keypair,
    sign_message,
    verify_signature,
)


def address_from_public_key(public_key_b64: str) -> str:
    """Derive a 40-char address from a base64 public key."""
    pub_bytes = base64.b64decode(public_key_b64.encode("utf-8"))
    return hashlib.sha256(pub_bytes).hexdigest()[:40]


def _detect_algo_from_sk_len(sk_len: int) -> Optional[str]:
    return {
        2560: "dilithium",
        4032: "ml-dsa-65",
        4896: "ml-dsa-87",
        64: "slh-dsa",
        2624: "dual",
    }.get(sk_len)


def create_wallet(algorithm: str = "dilithium") -> Dict[str, str]:
    """Generate a PQC wallet. entropy_source is ANU only when the pool has bytes."""
    from quantum_chain.qrng import get_quantum_random

    qrng = get_quantum_random(count=32, data_type="uint8")
    keypair = generate_keypair(algorithm or "dilithium")
    address = address_from_public_key(str(keypair["public_key"]))
    return {
        "address": address,
        "public_key": str(keypair["public_key"]),
        "secret_key": str(keypair["secret_key"]),
        "algorithm": str(keypair.get("algorithm", "dilithium")),
        "provider": str(keypair.get("provider", "unknown")),
        "entropy_source": str(qrng.get("source", "csprng-fallback")),
        "quantum_entropy": bool(qrng.get("quantum")),
    }


def sign_transaction(tx_id: str, secret_key_b64: str, algorithm: Optional[str] = None) -> str:
    """Sign tx hash with explicit or key-length-inferred PQC algorithm."""
    algo = (algorithm or "").strip()
    if not algo:
        try:
            sk_len = len(base64.b64decode(secret_key_b64.encode("utf-8")))
            algo = _detect_algo_from_sk_len(sk_len) or "dilithium"
        except Exception:
            algo = "dilithium"
    result = sign_message(tx_id, secret_key_b64, algo)
    return str(result["signature"])


def verify_transaction_signature(tx_id: str, signature_b64: str, public_key_b64: str) -> bool:
    """Verify tx signature with fail-closed auto-dispatch by decoded (pk_len, sig_len)."""
    try:
        pk_len = len(base64.b64decode(public_key_b64.encode("utf-8")))
        sig_len = len(base64.b64decode(signature_b64.encode("utf-8")))
    except Exception:
        return False
    algo = detect_algorithm_from_pk_sig_len(pk_len, sig_len) or detect_algorithm_from_pk_len(pk_len)
    if not algo:
        return False
    try:
        result = verify_signature(tx_id, signature_b64, public_key_b64, algo)
        return bool(result.get("valid", False))
    except Exception:
        return False
