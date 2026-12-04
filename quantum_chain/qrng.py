"""QRNG with ANU pool. CSPRNG is allowed but never labeled quantum."""
from __future__ import annotations

import os
import secrets
import threading
import time
from typing import Dict, List, Optional

import requests

ANU_API_URL = "https://api.quantumnumbers.anu.edu.au"
ANU_API_KEY = os.getenv("ANU_QRNG_API_KEY", "").strip()
MAX_QRNG_COUNT = 1024
_POOL_TARGET = 1024
_REFILL_COOLDOWN = 300.0

_lock = threading.Lock()
_pool: List[int] = []
_pool_source = "anu-qrng"
_last_error = ""
_last_refill_at = 0.0
_last_quantum = False


def _normalize_count(count: int) -> int:
    if count < 1:
        return 1
    return min(count, MAX_QRNG_COUNT)


def _csprng_numbers(count: int, data_type: str) -> List[int]:
    upper = 256 if data_type == "uint8" else 65536
    return [secrets.randbelow(upper) for _ in range(count)]


def qrng_status() -> Dict[str, object]:
    with _lock:
        return {
            "key_configured": bool(ANU_API_KEY),
            "quantum": bool(_pool) and _last_quantum,
            "source": _pool_source if _pool else "csprng-fallback",
            "pool_size": len(_pool),
            "last_error": _last_error,
            "quantum_label_allowed": bool(_pool),
        }


def _refill_pool_unlocked() -> None:
    global _last_error, _last_refill_at, _pool_source
    now = time.time()
    if now - _last_refill_at < _REFILL_COOLDOWN:
        return
    _last_refill_at = now
    if not ANU_API_KEY:
        _last_error = "ANU_QRNG_API_KEY not set"
        return
    need = max(32, _POOL_TARGET - len(_pool))
    need = min(need, MAX_QRNG_COUNT)
    try:
        response = requests.get(
            ANU_API_URL,
            params={"length": need, "type": "uint8"},
            headers={"x-api-key": ANU_API_KEY},
            timeout=10,
        )
        if response.status_code == 429:
            _last_error = "anu_rate_limited"
            return
        if not response.ok:
            _last_error = f"anu_http_{response.status_code}"
            return
        payload = response.json()
        numbers = payload.get("data", [])
        if not isinstance(numbers, list) or not numbers:
            _last_error = "anu_empty"
            return
        _pool.extend(int(n) & 0xFF for n in numbers)
        _pool_source = "anu-qrng"
        _last_error = ""
    except Exception as exc:
        _last_error = f"anu_error:{type(exc).__name__}"


def get_quantum_random(count: int = 10, data_type: str = "uint8") -> Dict[str, object]:
    """Return numbers. quantum=True only when bytes came from ANU."""
    global _last_quantum
    count = _normalize_count(count)
    data_type = data_type if data_type in ("uint8", "uint16") else "uint8"
    needed_bytes = count * (2 if data_type == "uint16" else 1)

    with _lock:
        if len(_pool) < needed_bytes:
            _refill_pool_unlocked()
        if len(_pool) >= needed_bytes:
            raw = _pool[:needed_bytes]
            del _pool[:needed_bytes]
            _last_quantum = True
            if data_type == "uint16":
                numbers = [(raw[i] << 8) | raw[i + 1] for i in range(0, needed_bytes, 2)]
            else:
                numbers = raw
            return {
                "success": True,
                "quantum": True,
                "source": "anu-qrng",
                "type": data_type,
                "count": len(numbers),
                "numbers": numbers,
                "timestamp": time.time(),
            }
        _last_quantum = False
        fallback = _csprng_numbers(count, data_type)
        return {
            "success": True,
            "quantum": False,
            "source": "csprng-fallback",
            "type": data_type,
            "count": len(fallback),
            "numbers": fallback,
            "reason": _last_error or "anu_unavailable",
            "timestamp": time.time(),
        }


def quantum_validator_selection(validators: List[str], num_select: int = 1) -> Dict[str, object]:
    if not validators:
        return {
            "success": False,
            "error": "No validators provided",
            "selected_validators": [],
            "quantum": False,
        }
    num_select = max(1, min(num_select, len(validators)))
    random_data = get_quantum_random(count=num_select, data_type="uint16")
    picks: List[str] = []
    for n in random_data["numbers"]:
        picks.append(validators[int(n) % len(validators)])
    quantum = bool(random_data.get("quantum"))
    return {
        "success": True,
        "selected_validators": picks,
        "randomness_source": random_data["source"],
        "quantum": quantum,
        "quantum_numbers_used": random_data["numbers"] if quantum else [],
        "timestamp": time.time(),
    }
