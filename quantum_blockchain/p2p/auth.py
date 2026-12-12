"""Post-quantum P2P handshake authentication v2 (FIPS 204 ML-DSA + FIPS 205 SLH-DSA + anti-replay nonce)."""

from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
from typing import Any, Dict, Tuple

from ..wallet import address_from_public_key, sign_transaction, verify_transaction_signature

HS_VERSION = 2
REQUIRE_HANDSHAKE = os.getenv("QCHAIN_P2P_REQUIRE_HANDSHAKE", "1") != "0"
ALLOW_LEGACY_HS1 = os.getenv("QCHAIN_P2P_ALLOW_LEGACY_HS1", "0") == "1"
MAX_CLOCK_SKEW_SEC = max(30, int(os.getenv("QCHAIN_P2P_HS_SKEW_SEC", "120") or "120"))
REPLAY_TTL_SEC = max(300, MAX_CLOCK_SKEW_SEC * 2 + 60)
MAX_REPLAY_ENTRIES = 10_000

_REPLAY_LOCK = threading.Lock()
_SEEN_NONCES: Dict[str, float] = {}


def reset_replay_cache() -> None:
    """Clear in-memory handshake replay cache (used by tests)."""
    with _REPLAY_LOCK:
        _SEEN_NONCES.clear()


def _check_and_record_nonce(cache_key: str, now_ts: float) -> bool:
    """Return True if nonce is fresh and newly recorded; False if replayed."""
    with _REPLAY_LOCK:
        if len(_SEEN_NONCES) > MAX_REPLAY_ENTRIES or any(exp <= now_ts for exp in list(_SEEN_NONCES.values())[:16]):
            expired = [k for k, exp in _SEEN_NONCES.items() if exp <= now_ts]
            for k in expired:
                _SEEN_NONCES.pop(k, None)
            if len(_SEEN_NONCES) >= MAX_REPLAY_ENTRIES:
                for k, _ in sorted(_SEEN_NONCES.items(), key=lambda kv: kv[1])[: len(_SEEN_NONCES) // 4]:
                    _SEEN_NONCES.pop(k, None)
        exp = _SEEN_NONCES.get(cache_key)
        if exp is not None and exp > now_ts:
            return False
        _SEEN_NONCES[cache_key] = now_ts + REPLAY_TTL_SEC
        return True


def handshake_digest(
    chain_id: int,
    node_id: str,
    address: str,
    role: str,
    *,
    ts: int | None = None,
    nonce: str = "",
    version: int = HS_VERSION,
) -> str:
    addr_clean = str(address).strip().lower()
    role_clean = str(role).strip().lower()
    if int(version) >= 2:
        nonce_clean = str(nonce).strip().lower()
        canonical = f"qmc-hs2|{int(chain_id)}|{node_id}|{addr_clean}|{role_clean}|{int(ts or 0)}|{nonce_clean}"
    else:
        canonical = f"qmc-hs1|{int(chain_id)}|{node_id}|{addr_clean}|{role_clean}"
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
    ts: int | None = None,
    nonce: str = "",
) -> Dict[str, Any]:
    hs_ts = int(time.time()) if ts is None else int(ts)
    hs_nonce = str(nonce).strip().lower() or secrets.token_hex(16)
    digest = handshake_digest(
        chain_id,
        node_id,
        address,
        role,
        ts=hs_ts,
        nonce=hs_nonce,
        version=HS_VERSION,
    )
    payload: Dict[str, Any] = {
        "chain_id": int(chain_id),
        "height": int(height),
        "role": str(role),
        "address": str(address).strip().lower(),
        "public_key": str(public_key),
        "signature": sign_transaction(digest, secret_key, algorithm=algorithm or None),
        "hs_version": HS_VERSION,
        "ts": hs_ts,
        "nonce": hs_nonce,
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
    *,
    check_replay: bool = True,
    now: float | None = None,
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

    hs_version = int(payload.get("hs_version", 1) or 1)
    if hs_version < 2:
        if not ALLOW_LEGACY_HS1:
            return False, "handshake v2 with fresh nonce required", {}
        digest = handshake_digest(chain_id, node_id, address, role, version=1)
        if not verify_transaction_signature(digest, signature, public_key):
            return False, "bad PQC handshake signature", {}
        return True, "", {"address": address, "role": role, "hs_version": "1"}

    try:
        hs_ts = int(payload.get("ts"))
    except (TypeError, ValueError):
        return False, "missing or invalid handshake timestamp", {}
    now_ts = float(time.time() if now is None else now)
    if abs(now_ts - hs_ts) > MAX_CLOCK_SKEW_SEC:
        return False, "handshake timestamp outside allowed skew window", {}

    hs_nonce = str(payload.get("nonce", "")).strip().lower()
    if len(hs_nonce) < 32 or len(hs_nonce) > 64 or any(ch not in "0123456789abcdef" for ch in hs_nonce):
        return False, "invalid handshake nonce (expected 32-64 hex chars)", {}

    digest = handshake_digest(
        chain_id,
        node_id,
        address,
        role,
        ts=hs_ts,
        nonce=hs_nonce,
        version=2,
    )
    if not verify_transaction_signature(digest, signature, public_key):
        return False, "bad PQC handshake signature", {}

    if check_replay:
        cache_key = f"{chain_id}:{address}:{hs_nonce}"
        if not _check_and_record_nonce(cache_key, now_ts):
            return False, "replayed handshake nonce", {}

    return True, "", {"address": address, "role": role, "hs_version": "2"}
