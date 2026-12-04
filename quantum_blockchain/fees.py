"""Fee and gas utilities for the quantum blockchain (with byte-weighted PQC witness pricing)."""

from __future__ import annotations

import base64

from .config import load_chain_config
from .models import Transaction

WITNESS_FREE_BYTES = 4000
WITNESS_FEE_PER_BYTE = 0.000001  # 1e-6 QWD per witness byte above baseline ML-DSA-44 (3732B)

_EXPECTED_WITNESS_BY_ALGO = {
    "dilithium": 1312 + 2420,
    "ml-dsa-44": 1312 + 2420,
    "ml-dsa-65": 1952 + 3309,
    "ml-dsa-87": 2592 + 4627,
    "slh-dsa-128s": 32 + 7856,
    "slh-dsa": 32 + 17088,
    "slh-dsa-sha2-128s": 32 + 7856,
    "slh-dsa-sha2-128f": 32 + 17088,
    "dual-s": 1344 + 10276,
    "dual-pqc-s": 1344 + 10276,
    "dual-pqc-compact": 1344 + 10276,
    "dual": 1344 + 19508,
    "dual-pqc": 1344 + 19508,
}

_EXPECTED_SIG_FROM_PK = {
    1312: 2420,
    1952: 3309,
    2592: 4627,
    32: 17088,
    1344: 19508,
}


def witness_size_bytes(tx: Transaction, algorithm: str = "") -> int:
    """Return decoded public_key + signature byte length, or expected witness bytes pre-sign."""
    pk_b64 = str(getattr(tx, "public_key", "") or "").strip()
    sig_b64 = str(getattr(tx, "signature", "") or "").strip()
    if pk_b64 and sig_b64:
        try:
            return len(base64.b64decode(pk_b64.encode("utf-8"))) + len(base64.b64decode(sig_b64.encode("utf-8")))
        except Exception:
            pass
    algo_norm = (algorithm or "").strip().lower()
    if algo_norm in _EXPECTED_WITNESS_BY_ALGO:
        return _EXPECTED_WITNESS_BY_ALGO[algo_norm]
    if pk_b64:
        try:
            pk_len = len(base64.b64decode(pk_b64.encode("utf-8")))
            if pk_len in _EXPECTED_SIG_FROM_PK:
                return pk_len + _EXPECTED_SIG_FROM_PK[pk_len]
        except Exception:
            pass
    return 0


def witness_surcharge(tx: Transaction, algorithm: str = "") -> float:
    """Extra anti-spam fee for witnesses exceeding the 4,000-byte ML-DSA-44 baseline."""
    w_bytes = witness_size_bytes(tx, algorithm=algorithm)
    excess = max(0, w_bytes - WITNESS_FREE_BYTES)
    return round(excess * WITNESS_FEE_PER_BYTE, 6)


def calculate_fee(tx: Transaction, algorithm: str = "") -> float:
    """Calculate fee from tx type, data payload size, and PQC witness size."""
    cfg = load_chain_config()
    data_len = len(tx.data or "")
    data_fee = data_len * 0.00001
    type_multiplier = 10.0 if tx.tx_type == "deploy_contract" else 1.0
    w_fee = witness_surcharge(tx, algorithm=algorithm)
    fee = (cfg.base_fee * type_multiplier) + data_fee + w_fee
    return round(max(fee, 0.0), 6)


def estimate_gas(tx: Transaction, algorithm: str = "") -> int:
    """Conservative gas estimate accounting for payload and witness bytes."""
    base = 21_000
    per_byte = 8
    if tx.tx_type == "deploy_contract":
        base = 200_000
    elif tx.tx_type == "call_contract":
        base = 60_000
    w_bytes = witness_size_bytes(tx, algorithm=algorithm)
    witness_gas = max(0, w_bytes - WITNESS_FREE_BYTES) * 2
    return int(base + (len(tx.data or "") * per_byte) + witness_gas)
