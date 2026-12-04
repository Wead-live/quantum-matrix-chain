"""Wallet helpers backed by crypto-agile NIST PQC signatures (FIPS 204 ML-DSA + FIPS 205 SLH-DSA)."""

from __future__ import annotations

import base64
import hashlib
import threading
from typing import Any, Dict, Optional, Union

from quantum_chain.pqc import (
    detect_algorithm_from_pk_len,
    detect_algorithm_from_pk_sig_len,
    generate_keypair,
    sign_message,
    verify_signature,
)

# Bounded in-process mapping from SHA-256(secret_key_b64) -> suite so legacy callers
# passing wallet["secret_key"] still resolve slh-dsa-128s vs slh-dsa and dual-s vs dual.
_HINT_LOCK = threading.Lock()
_SK_ALGO_HINTS: Dict[str, str] = {}
_MAX_HINTS = 4096
_AMBIGUOUS_SK_LENS = {
    64: ("slh-dsa-128s", "slh-dsa"),
    2624: ("dual-s", "dual"),
}
_UNAMBIGUOUS_SK_LENS = {
    2560: "dilithium",
    4032: "ml-dsa-65",
    4896: "ml-dsa-87",
}


def register_wallet_algorithm(secret_key_b64: str, algorithm: str) -> None:
    """Record suite hint keyed only by SHA-256 of secret key (never stores secret key)."""
    sk = str(secret_key_b64 or "").strip()
    algo = str(algorithm or "").strip().lower()
    if not sk or not algo:
        return
    digest = hashlib.sha256(sk.encode("utf-8")).hexdigest()
    with _HINT_LOCK:
        if len(_SK_ALGO_HINTS) >= _MAX_HINTS and digest not in _SK_ALGO_HINTS:
            _SK_ALGO_HINTS.pop(next(iter(_SK_ALGO_HINTS)))
        _SK_ALGO_HINTS[digest] = algo


def _lookup_algo_hint(secret_key_b64: str) -> Optional[str]:
    sk = str(secret_key_b64 or "").strip()
    if not sk:
        return None
    digest = hashlib.sha256(sk.encode("utf-8")).hexdigest()
    with _HINT_LOCK:
        return _SK_ALGO_HINTS.get(digest)


def address_from_public_key(public_key_b64: str) -> str:
    """Derive a 40-char address from a base64 public key."""
    pub_bytes = base64.b64decode(public_key_b64.encode("utf-8"))
    return hashlib.sha256(pub_bytes).hexdigest()[:40]


def _detect_algo_from_sk_len(sk_len: int) -> Optional[str]:
    return _UNAMBIGUOUS_SK_LENS.get(sk_len)


def create_wallet(algorithm: str = "dilithium") -> Dict[str, Any]:
    """Generate a PQC wallet and store its explicit algorithm suite."""
    from quantum_chain.qrng import get_quantum_random

    qrng = get_quantum_random(count=32, data_type="uint8")
    keypair = generate_keypair(algorithm or "dilithium")
    algo = str(keypair.get("algorithm", "dilithium"))
    secret_key = str(keypair["secret_key"])
    register_wallet_algorithm(secret_key, algo)
    address = address_from_public_key(str(keypair["public_key"]))
    return {
        "address": address,
        "public_key": str(keypair["public_key"]),
        "secret_key": secret_key,
        "algorithm": algo,
        "provider": str(keypair.get("provider", "unknown")),
        "entropy_source": str(qrng.get("source", "csprng-fallback")),
        "quantum_entropy": bool(qrng.get("quantum")),
    }


def sign_transaction(
    tx_id: str,
    secret_key_or_wallet: Union[str, Dict[str, Any]],
    algorithm: Optional[str] = None,
) -> str:
    """Sign tx hash using stored wallet algorithm, explicit algorithm, or unambiguous length."""
    if isinstance(secret_key_or_wallet, dict):
        secret_key_b64 = str(secret_key_or_wallet.get("secret_key", ""))
        algo = (algorithm or str(secret_key_or_wallet.get("algorithm") or "")).strip()
    else:
        secret_key_b64 = str(secret_key_or_wallet)
        algo = (algorithm or "").strip()

    if not algo:
        algo = _lookup_algo_hint(secret_key_b64) or ""

    if not algo:
        try:
            sk_len = len(base64.b64decode(secret_key_b64.encode("utf-8")))
        except Exception:
            sk_len = -1
        if sk_len in _AMBIGUOUS_SK_LENS:
            choices = " or ".join(_AMBIGUOUS_SK_LENS[sk_len])
            raise ValueError(
                f"Ambiguous {sk_len}-byte secret key ({choices}): pass the wallet dict "
                "to sign_transaction(tx_id, wallet) or pass algorithm= explicitly."
            )
        algo = _detect_algo_from_sk_len(sk_len) or "dilithium"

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
