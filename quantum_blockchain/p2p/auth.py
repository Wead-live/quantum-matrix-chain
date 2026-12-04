"""Post-quantum P2P handshake authentication (FIPS 204 ML-DSA + FIPS 205 SLH-DSA)."""

from __future__ import annotations

import hashlib
import os
from typing import Any, Dict, Tuple

from ..wallet import address_from_public_key, sign_transaction, verify_transaction_signature

HS_VERSION = 1
REQUIRE_HANDSHAKE = os.getenv("QCHAIN_P2P_REQUIRE_HANDSHAKE", "1") != "0"


def handshake_digest(chain_id: int, node_id: str, address: str, role: str) -> str:
    canonical = f"qmc-hs1|{int(chain_id)}|{node_id}|{str(address).strip().lower()}|{str(role).strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_handshake_payload(
    *,
    chain_id: int,
    node_id: str,
    height: int,
    role: str,
    address: str,
    public_key: str,
    secret_key: str,
    algorithm: str = "",
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    digest = handshake_digest(chain_id, node_id, address, role)
    payload: Dict[str, Any] = {
        "chain_id": int(chain_id),
        "height": int(height),
        "role": str(role),
        "address": str(address).strip().lower(),
        "public_key": str(public_key),
        "signature": sign_transaction(digest, secret_key, algorithm=algorithm or None),
        "hs_version": HS_VERSION,
    }
    if algorithm:
        payload["algorithm"] = str(algorithm).strip().lower()
    if extra:
        payload.update(extra)
    return payload


def verify_handshake_payload(
    payload: Dict[str, Any],
    node_id: str,
    expected_chain_id: int,
) -> Tuple[bool, str, Dict[str, str]]:
    if not isinstance(payload, dict):
        return False, "invalid payload", {}
    chain_id = int(payload.get("chain_id", 0) or 0)
    if chain_id != int(expected_chain_id):
        return False, "chain_id mismatch", {}
    address = str(payload.get("address", "")).strip().lower()
    public_key = str(payload.get("public_key", "")).strip()
    signature = str(payload.get("signature", "")).strip()
    role = str(payload.get("role", "peer")).strip().lower() or "peer"
    if not address or not public_key or not signature or not node_id:
        return False, "missing handshake fields", {}
    try:
        derived = address_from_public_key(public_key)
    except Exception:
        return False, "bad public_key", {}
    if derived != address:
        return False, "address/public_key mismatch", {}
    digest = handshake_digest(chain_id, node_id, address, role)
    if not verify_transaction_signature(digest, signature, public_key):
        return False, "bad PQC handshake signature", {}
    return True, "", {"address": address, "role": role}
