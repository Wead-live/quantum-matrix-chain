"""Proof-of-Quantum consensus helpers."""

from __future__ import annotations

import hashlib
import math
import os
import random
import threading
import time
from typing import Any, Dict, List, Tuple

from quantum_chain.experiments import run_bell_state_experiment
from quantum_chain.qrng import get_quantum_random

from .config import load_chain_config
from .models import Account


_LAST_SEED_META: Dict[str, object] = {"source": "unknown", "quantum": False}

# First mainnet (7771) height at which each seal became mandatory. Measured
# on the live chain 2 Sep 2026. Below these heights a missing field is legacy;
# at or above, a missing field is a rejected block. Field-absent is never
# "legacy" on its own.
SEAL_FIRST_HEIGHT: Dict[str, int] = {
    "spectral": 480305,
    "extraction": 480846,
    "qsm_header": 484940,
    "epoch_type": 485034,
}

# Hard cap for a hardware (Origin/Wukong) attempt inside the block slot.
HW_MAX_SEC = float(os.getenv("QCHAIN_HW_MAX_SEC", "8"))


def seal_required(field: str, height: object) -> bool:
    """True when the seal is mandatory at this height (None height = strict)."""
    if height is None:
        return True
    try:
        h = int(height)
    except (TypeError, ValueError):
        return True
    if load_chain_config().fixed_genesis:
        # The heights above are history of 7771. A new network needs every seal from the start;
        # genesis alone has no QSM header, because no block comes before it.
        return h >= (1 if field == "qsm_header" else 0)
    return h >= int(SEAL_FIRST_HEIGHT.get(field, 0))


def generate_quantum_seed() -> str:
    """Fetch 32 random bytes and return hex seed. Meta is stamped onto proofs."""
    global _LAST_SEED_META
    result = get_quantum_random(count=32, data_type="uint8")
    numbers = result.get("numbers", [])
    seed_bytes = bytes(int(n) & 0xFF for n in numbers) if numbers else bytes([0] * 32)
    _LAST_SEED_META = {
        "source": result.get("source", "csprng-fallback"),
        "quantum": bool(result.get("quantum")),
        "reason": result.get("reason", ""),
    }
    return seed_bytes.hex()


def select_validator(quantum_seed: str, validators: List[Account]) -> Account:
    """Select validator deterministically from seed."""
    if not validators:
        raise ValueError("No validators available")
    seed_int = int(quantum_seed[:16], 16)
    index = seed_int % len(validators)
    return validators[index]


def quorum_threshold(validator_count: int) -> int:
    """ceil(2n/3) once there are at least 3 staked validators; else 0 (legacy)."""
    n = int(validator_count)
    if n < 3:
        return 0
    return max(2, (2 * n + 2) // 3)


def normalize_votes(raw: Any) -> List[Dict[str, str]]:
    if not isinstance(raw, list):
        return []
    votes: List[Dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        entry = {
            "address": str(item.get("address", "")).strip(),
            "public_key": str(item.get("public_key", "")).strip(),
            "signature": str(item.get("signature", "")).strip(),
        }
        algo = str(item.get("algorithm", "") or "").strip().lower()
        if algo:
            entry["algorithm"] = algo
        votes.append(entry)
    return votes


def count_valid_block_votes(
    block_hash: str,
    votes: List[Dict[str, str]],
    active_validators: List[Account],
) -> int:
    from .wallet import address_from_public_key, verify_transaction_signature

    active = {item.address: item for item in active_validators}
    seen = set()
    valid = 0
    for vote in votes:
        addr = vote.get("address", "")
        pk = vote.get("public_key", "")
        sig = vote.get("signature", "")
        if not addr or not pk or not sig or addr in seen or addr not in active:
            continue
        if address_from_public_key(pk) != addr:
            continue
        if not verify_transaction_signature(block_hash, sig, pk):
            continue
        seen.add(addr)
        valid += 1
    return valid


def votes_meet_quorum(
    block_hash: str,
    votes: List[Dict[str, str]],
    active_validators: List[Account],
) -> Tuple[bool, str]:
    n = len(active_validators)
    need = quorum_threshold(n)
    if need <= 0:
        return True, "quorum not required"
    got = count_valid_block_votes(block_hash, votes, active_validators)
    if got < need:
        return False, f"Need {need} Dilithium validator votes, got {got}"
    return True, f"{got}/{n} Dilithium votes"


def _angles_from_seed(quantum_seed: str) -> List[float]:
    raw = bytes.fromhex((quantum_seed + "0" * 64)[:64])[:6]
    angles: List[float] = []
    for i in range(0, 6, 2):
        value = int.from_bytes(raw[i : i + 2], "big")
        angles.append((value / 65535.0) * 2.0 * math.pi)
    return angles


def _simulated_histogram(quantum_seed: str, shots: int) -> Dict[str, int]:
    digest = hashlib.sha256(quantum_seed.encode("utf-8")).hexdigest()
    seed = int(digest[:16], 16)
    rng = random.Random(seed)
    p0 = 0.5 + (rng.random() - 0.5) * 0.1
    c000 = int(shots * p0)
    c111 = shots - c000
    return {"000": c000, "111": c111}


def _run_bell_capped(*, use_hardware: bool, shots: int) -> Dict[str, Any]:
    """Never let a cloud QPU attempt hold the block slot.

    The hardware call runs on a helper thread with a hard wall-clock cap; on
    timeout the block falls back to the local simulator. The helper thread is
    left to finish (and trip the Origin backoff) on its own.
    """
    if not use_hardware:
        return run_bell_state_experiment(use_hardware=False, shots=shots)
    box: Dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["result"] = run_bell_state_experiment(use_hardware=True, shots=shots)
        except Exception as exc:  # pragma: no cover - surfaced below
            box["error"] = exc

    t = threading.Thread(target=_worker, name="qchain-hw-attempt", daemon=True)
    t.start()
    t.join(max(1.0, HW_MAX_SEC))
    if t.is_alive():
        print(f"[QCHAIN] hardware attempt exceeded {HW_MAX_SEC:.0f}s — using quantum-sim for this block")
        return run_bell_state_experiment(use_hardware=False, shots=shots)
    if "error" in box:
        raise box["error"]
    return box.get("result") or {}


def generate_quantum_proof(quantum_seed: str, shots: int = 1000, use_hardware: bool = True) -> Dict[str, object]:
    """Generate proof with seed-derived metadata and backend execution."""
    angles = _angles_from_seed(quantum_seed)
    backend = "simulated"
    histogram: Dict[str, int]

    try:
        bell = _run_bell_capped(use_hardware=use_hardware, shots=shots)
        results = bell.get("results", {})
        if isinstance(results, dict) and results:
            histogram = {str(k).zfill(3)[-3:]: int(v) if isinstance(v, int) else int(float(v) * shots) for k, v in results.items()}
            source = bell.get("source", "")
            if source == "origin-quantum-cloud":
                backend = "wukong"
            elif "pyqpanda" in source:
                backend = "quantum-sim"
            else:
                backend = "simulated"
        else:
            histogram = _simulated_histogram(quantum_seed, shots)
    except Exception:
        histogram = _simulated_histogram(quantum_seed, shots)

    proof = {
        "circuit_type": "parameterized_ghz",
        "seed_used": quantum_seed,
        "entropy_source": _LAST_SEED_META.get("source", "unknown"),
        "quantum_entropy": bool(_LAST_SEED_META.get("quantum")),
        "angles": angles,
        "histogram": histogram,
        "shots": int(shots),
        "backend": backend,
        "timestamp": time.time(),
    }
    try:
        from riemann_spectral import block_spectral_seal
        proof["spectral"] = block_spectral_seal(quantum_seed)
    except Exception as exc:
        raise RuntimeError(f"Riemann GUE seal required: {exc}") from exc
    try:
        from spectral_extract import extract_from_seed
        proof["extraction"] = extract_from_seed(quantum_seed)
    except Exception as exc:
        raise RuntimeError(f"C_s / K(t) extraction required: {exc}") from exc
    from spectral_epochs import attach_epoch_labels
    return attach_epoch_labels(proof)


def verify_quantum_proof(
    quantum_seed: str, proof: Dict[str, object], height: object = None
) -> Tuple[bool, str]:
    """Perform deterministic and statistical sanity checks on proof.

    height=None is strict (every seal required). With a height, seals that
    were not yet mandatory at that height may be absent; when present they
    are still verified.
    """
    if not isinstance(proof, dict):
        return False, "Invalid proof type"

    expected = _angles_from_seed(quantum_seed)
    received = proof.get("angles", [])
    if not isinstance(received, list) or len(received) != 3:
        return False, "Missing proof angles"
    for i in range(3):
        if abs(float(received[i]) - expected[i]) > 1e-6:
            return False, "Proof angles mismatch seed"

    histogram = proof.get("histogram", {})
    if not isinstance(histogram, dict) or not histogram:
        return False, "Missing histogram"

    shots = int(proof.get("shots", 0))
    total = sum(max(0, int(v)) for v in histogram.values())
    if shots <= 0 or total <= 0:
        return False, "Invalid shot count"
    if abs(total - shots) > max(2, shots * 0.02):
        return False, "Histogram sum mismatch shots"

    # Lightweight plausibility check: not overly skewed for GHZ-like expected pattern.
    top = max(int(v) for v in histogram.values())
    ratio = top / float(total)
    if ratio > 0.98:
        return False, "Histogram distribution implausible"

    from riemann_spectral import verify_block_spectral_seal
    if seal_required("spectral", height) or proof.get("spectral"):
        ok_s, msg_s = verify_block_spectral_seal(quantum_seed, proof.get("spectral"))
        if not ok_s:
            return False, msg_s
    from spectral_extract import verify_extraction_seal
    if seal_required("extraction", height) or proof.get("extraction"):
        ok_e, msg_e = verify_extraction_seal(quantum_seed, proof.get("extraction"))
        if not ok_e:
            return False, msg_e
    from qsm_header import qsm_header_present

    if seal_required("qsm_header", height) or proof.get("qsm_header"):
        ok_h, msg_h = qsm_header_present(proof)
        if not ok_h:
            return False, msg_h
    from spectral_epochs import verify_epoch_seal

    ok_f, msg_f = verify_epoch_seal(proof, require_epoch=seal_required("epoch_type", height))
    if not ok_f:
        return False, msg_f
    return True, "Quantum proof + GUE seal + C_s/K(t) extraction + QSM header + epoch labels verified"
