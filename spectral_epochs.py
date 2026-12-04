"""
Sim vs hardware epochs — Phase F (WEAD_QMC_PHASE_F_EPOCHS_V1).

Two epoch types: sim and hardware. Sim cannot mint hardware rewards.
hardware_poq is true only on a measured labelled hardware backend.
quantum-sim is never hardware PoQ. Wukong is not stamped on sim extract.
Rented QPU time is not WeAD-only. ANU empty ⇒ quantum: false.

Does not change qsm_bind / extract bind computation.
Private validator keys remain off-repo; verifier source is public.
"""
from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path
from typing import Any

import numpy as np

from riemann_spectral import _ks_distance, _rng_from_seed, poisson_cdf, wigner_gue_cdf
from spectral_extract import (
    EXTRACT_MODEL,
    EXTRACT_N,
    EXTRACT_TMAX,
    circular_spacings,
    extract_from_seed,
)
from spectral_windows import (
    BIND_M,
    KS_GUE_MAX,
    KS_MARGIN,
    WINDOWS_MODEL,
    _closer_kt,
    _load_or_measure,
    diagonal_phase_form_factor,
)

EPOCHS_MODEL = "spectral-epochs-v1"
EPOCH_SIM = "sim"
EPOCH_HARDWARE = "hardware"
PAPER_URL = "/qmc-white-paper"
CACHE_PATH = Path(
    os.environ.get(
        "QMC_EPOCHS_CACHE_PATH",
        str(Path(__file__).resolve().parent / "data" / "qmc_spectral_epochs.json"),
    )
)
DRAWS = 16

# Live labelled backend. Measured. Not a QPU.
SIM_BACKEND = "quantum-sim"

BACKENDS = [
    {
        "id": SIM_BACKEND,
        "epoch_type": EPOCH_SIM,
        "measured": True,
        "online": True,
        "hardware_poq": False,
        "wead_only": True,
        "label": "exact numpy C_s extract (live)",
        "note": "This is the live spectral backend. Not a fridge.",
    },
    {
        "id": "anu-qrng",
        "epoch_type": "entropy",
        "measured": True,
        "online": None,
        "hardware_poq": False,
        "wead_only": False,
        "label": "ANU QRNG pool — entropy, not a circuit",
        "note": "Empty pool ⇒ quantum: false. Not hardware PoQ.",
    },
    {
        "id": "origin-wukong",
        "epoch_type": EPOCH_HARDWARE,
        "measured": False,
        "online": False,
        "hardware_poq": False,
        "wead_only": False,
        "label": "Origin Quantum Wukong",
        "note": "Not measured. Do not stamp Wukong on quantum-sim.",
    },
    {
        "id": "ionq-cloud",
        "epoch_type": EPOCH_HARDWARE,
        "measured": False,
        "online": False,
        "hardware_poq": False,
        "wead_only": False,
        "label": "IonQ cloud (rented)",
        "note": "Rented QPU / simulator time is not WeAD-only.",
    },
]


def _qrng() -> dict[str, Any]:
    try:
        from quantum_chain.qrng import qrng_status
        return dict(qrng_status() or {})
    except Exception:
        return {"quantum": False, "pool_size": 0, "source": "unknown"}


def backend_is_measured_hardware(backend_id: str) -> bool:
    for row in BACKENDS:
        if row["id"] == backend_id:
            return bool(row["epoch_type"] == EPOCH_HARDWARE and row["measured"])
    return False


def can_mint_hardware_reward(
    epoch_type: str, backend_id: str, hardware_poq: bool
) -> bool:
    if epoch_type != EPOCH_HARDWARE:
        return False
    if not hardware_poq:
        return False
    return backend_is_measured_hardware(backend_id)


def attach_epoch_labels(proof: dict[str, Any]) -> dict[str, Any]:
    """Stamp sim epoch on a new proof. Never claim hardware PoQ. Un-stamp Wukong."""
    extract = proof.get("extraction") if isinstance(proof.get("extraction"), dict) else {}
    spectral_backend = str(extract.get("backend") or SIM_BACKEND)
    ghz = str(proof.get("backend") or "")
    if ghz == "wukong" and spectral_backend == SIM_BACKEND:
        proof["ghz_backend"] = "wukong"
        proof["backend"] = SIM_BACKEND
    elif not proof.get("backend"):
        proof["backend"] = spectral_backend
    proof["epoch_type"] = EPOCH_SIM
    proof["hardware_poq"] = False
    proof["hardware_reward_allowed"] = False
    if extract:
        extract["epoch_type"] = EPOCH_SIM
        extract["hardware_poq"] = False
        extract["hardware_reward_allowed"] = False
        proof["extraction"] = extract
    return proof


def verify_epoch_seal(proof: object, require_epoch: bool = False) -> tuple[bool, str]:
    """require_epoch=True (heights at/after the epoch seal start) rejects a
    proof with no epoch_type; a producer cannot drop the label."""
    if not isinstance(proof, dict) or not proof:
        return False, "missing quantum proof"
    extract = proof.get("extraction") if isinstance(proof.get("extraction"), dict) else {}
    epoch = str(proof.get("epoch_type") or extract.get("epoch_type") or "")
    hardware_poq = bool(proof.get("hardware_poq") or extract.get("hardware_poq"))
    reward = bool(
        proof.get("hardware_reward_allowed") or extract.get("hardware_reward_allowed")
    )
    backend = str(extract.get("backend") or proof.get("backend") or SIM_BACKEND)

    # Blocks before the epoch seal start have no epoch_type — treat as sim.
    if not epoch:
        if require_epoch:
            return False, "epoch_type is required at this height"
        epoch = EPOCH_SIM
        if hardware_poq or reward:
            return False, "hardware_poq/reward claimed on a block with no epoch type"
        return True, "legacy sim epoch (no epoch_type field)"

    if epoch not in (EPOCH_SIM, EPOCH_HARDWARE):
        return False, "unknown epoch_type"
    if hardware_poq and epoch != EPOCH_HARDWARE:
        return False, "hardware_poq claimed on sim epoch"
    if hardware_poq and not backend_is_measured_hardware(backend):
        return False, "hardware_poq claimed without a measured hardware backend"
    if epoch == EPOCH_HARDWARE and not backend_is_measured_hardware(backend):
        return False, "hardware epoch without a measured labelled backend"
    if reward and not can_mint_hardware_reward(epoch, backend, hardware_poq):
        return False, "sim epoch cannot mint hardware rewards"
    if backend == "wukong" and str(extract.get("backend") or "") == SIM_BACKEND and hardware_poq:
        return False, "Wukong stamped on quantum-sim extract"
    return True, f"{epoch} epoch verified"


def hardware_reward_decision(proof: object) -> dict[str, Any]:
    extract = {}
    if isinstance(proof, dict):
        extract = proof.get("extraction") if isinstance(proof.get("extraction"), dict) else {}
        epoch = str(proof.get("epoch_type") or extract.get("epoch_type") or EPOCH_SIM)
        backend = str(extract.get("backend") or proof.get("backend") or SIM_BACKEND)
        hardware_poq = bool(proof.get("hardware_poq") or extract.get("hardware_poq"))
    else:
        epoch, backend, hardware_poq = EPOCH_SIM, SIM_BACKEND, False
    allowed = can_mint_hardware_reward(epoch, backend, hardware_poq)
    return {
        "allowed": allowed,
        "minted": 0,
        "epoch_type": epoch,
        "backend": backend,
        "hardware_poq": hardware_poq,
        "reason": (
            "hardware rewards unlocked"
            if allowed
            else "sim epoch cannot mint hardware rewards"
        ),
    }


def _passes_ks(ks_gue: float, ks_poi: float) -> bool:
    return bool(ks_gue + KS_MARGIN < ks_poi and ks_gue < KS_GUE_MAX)


def _noisy_phases(phases: np.ndarray, seed: str, sigma: float) -> np.ndarray:
    rng = _rng_from_seed(f"depol|{seed}|{sigma}")
    out = np.asarray(phases, dtype=np.float64) + rng.normal(0.0, sigma, size=phases.size)
    return (out + math.pi) % (2.0 * math.pi) - math.pi


def _kt_from_phases(phases: np.ndarray, t_max: int = EXTRACT_TMAX) -> list[float]:
    dim = max(int(phases.size), 1)
    out: list[float] = []
    for t in range(1, t_max + 1):
        tr = np.sum(np.exp(1j * t * phases))
        out.append(round(float(abs(tr) ** 2) / dim, 6))
    return out


def _ks_of_phases(phases: np.ndarray) -> tuple[float, float]:
    spacings = circular_spacings(phases)
    if spacings.size < 4:
        return 1.0, 0.0
    return _ks_distance(spacings, wigner_gue_cdf), _ks_distance(spacings, poisson_cdf)


def measure_false_rejects() -> dict[str, Any]:
    """Exact sim vs Poisson vs a labelled depolarizing model (not a QPU)."""
    started = time.time()
    windows = _load_or_measure()
    cs_mean = (windows.get("k_t") or {}).get("cs_brickwork_mean") or []
    diag_mean = (windows.get("k_t") or {}).get("diagonal_poisson_mean") or []

    def score(kind: str, i: int) -> dict[str, Any]:
        seed = f"qmc-f-{kind}-{i:02d}"
        rec = extract_from_seed(seed, n=EXTRACT_N)
        phases = None
        if kind.startswith("depol"):
            sigma = 0.05 if kind == "depol05" else 0.20
            # Rebuild phases from a fresh extract unitary via the receipt's k_t
            # by re-extracting then noising the eigenphases.
            from spectral_extract import circuit_unitary, eigenphases

            phases = _noisy_phases(eigenphases(circuit_unitary(seed)), seed, sigma)
            ks_gue, ks_poi = _ks_of_phases(phases)
            kt = _kt_from_phases(phases)
        elif kind == "diag":
            ks_gue, ks_poi = 1.0, 0.0
            kt = diagonal_phase_form_factor(seed)
            rng = _rng_from_seed(f"diag|{seed}|{EXTRACT_N}")
            phases = rng.uniform(-math.pi, math.pi, size=1 << EXTRACT_N)
            ks_gue, ks_poi = _ks_of_phases(phases)
        else:
            ks_gue = float(rec.get("ks_gue") or 1.0)
            ks_poi = float(rec.get("ks_poisson") or 0.0)
            kt = [float(v) for v in (rec.get("k_t") or [])]
        closer = _closer_kt(kt, cs_mean, diag_mean)
        return {
            "ks_pass": _passes_ks(ks_gue, ks_poi),
            "closer_to": closer,
            "sim_like": closer == "cs-brickwork",
        }

    families = {
        "quantum-sim": "exact",
        "diagonal-poisson": "diag",
        "depolarizing-sigma-0.05": "depol05",
        "depolarizing-sigma-0.20": "depol20",
    }
    table = {}
    for name, kind in families.items():
        rows = [score(kind, i) for i in range(DRAWS)]
        n = float(len(rows))
        table[name] = {
            "draws": DRAWS,
            "ks_pass_rate": round(sum(1 for r in rows if r["ks_pass"]) / n, 4),
            "sim_like_rate": round(sum(1 for r in rows if r["sim_like"]) / n, 4),
            "false_reject_vs_sim": round(
                sum(1 for r in rows if not r["sim_like"]) / n, 4
            )
            if name == "quantum-sim"
            else None,
            "reject_vs_sim": round(
                sum(1 for r in rows if not r["sim_like"]) / n, 4
            )
            if name != "quantum-sim"
            else None,
            "hardware_poq": False,
            "not_a_qpu": name != "quantum-sim" or True,
        }
    table["quantum-sim"]["not_a_qpu"] = True
    table["quantum-sim"]["labelled_backend"] = SIM_BACKEND
    table["depolarizing-sigma-0.05"]["note"] = (
        "Hardware-like noise model — not Wukong, not a rented QPU."
    )
    table["depolarizing-sigma-0.20"]["note"] = (
        "Hardware-like noise model — not Wukong, not a rented QPU."
    )
    return {
        "model": EPOCHS_MODEL,
        "windows_model": WINDOWS_MODEL,
        "bind_M": BIND_M,
        "extract_n": EXTRACT_N,
        "measured_at": time.time(),
        "measure_ms": round((time.time() - started) * 1000.0, 1),
        "families": table,
        "note": (
            "False-reject vs sim = how often a family is closer to the "
            "diagonal-Poisson K(t) mean than to the exact C_s mean. "
            "quantum-sim is the measured labelled backend. No hardware "
            "backend is measured. hardware_poq stays false."
        ),
    }


def _load_or_measure_epochs() -> dict[str, Any]:
    if CACHE_PATH.exists():
        try:
            cached = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
            if cached.get("model") == EPOCHS_MODEL and cached.get("families"):
                return cached
        except Exception:
            pass
    table = measure_false_rejects()
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(table, indent=2), encoding="utf-8")
    except Exception:
        pass
    return table


def public_status(latest: object = None) -> dict[str, Any]:
    proof: dict[str, Any] = {}
    if latest is not None:
        proof = getattr(latest, "quantum_proof", None) or {}
        if not isinstance(proof, dict):
            proof = {}
    extract = proof.get("extraction") if isinstance(proof.get("extraction"), dict) else {}
    qrng = _qrng()
    return {
        "live": True,
        "phase": "F",
        "model": EPOCHS_MODEL,
        "epoch_type": str(proof.get("epoch_type") or extract.get("epoch_type") or EPOCH_SIM),
        "backend": str(extract.get("backend") or proof.get("backend") or SIM_BACKEND),
        "hardware_poq": False,
        "hardware_reward_allowed": False,
        "qrng_quantum": bool(qrng.get("quantum")),
        "path": "/api/quantum/spectral/epochs",
        "note": (
            "Two epoch types: sim and hardware. Sim cannot mint hardware "
            "rewards. quantum-sim is never hardware PoQ. ANU empty ⇒ "
            "quantum: false."
        ),
    }


def epochs_payload() -> dict[str, Any]:
    table = _load_or_measure_epochs()
    qrng = _qrng()
    backends = []
    for row in BACKENDS:
        item = dict(row)
        if item["id"] == "anu-qrng":
            item["online"] = bool(qrng.get("quantum"))
            item["pool_size"] = qrng.get("pool_size")
            item["source"] = qrng.get("source")
            item["quantum"] = bool(qrng.get("quantum"))
        backends.append(item)
    return {
        "success": True,
        "live": True,
        "phase": "F",
        "model": EPOCHS_MODEL,
        "paper": PAPER_URL,
        "extract_model": EXTRACT_MODEL,
        "epoch_types": [EPOCH_SIM, EPOCH_HARDWARE],
        "live_epoch": EPOCH_SIM,
        "hardware_poq": False,
        "hardware_reward_allowed": False,
        "backends": backends,
        "false_reject_vs_sim": table.get("families"),
        "measured_labelled_backend": {
            "id": SIM_BACKEND,
            "epoch_type": EPOCH_SIM,
            "hardware_poq": False,
            "note": "Measured. Sim. Not a QPU. hardware_poq stays false.",
        },
        "qrng": {
            "quantum": bool(qrng.get("quantum")),
            "pool_size": qrng.get("pool_size"),
            "source": qrng.get("source"),
            "rule": "ANU empty ⇒ quantum: false",
        },
        "rules": {
            "sim_cannot_mint_hardware_rewards": True,
            "quantum_sim_never_hardware_poq": True,
            "do_not_stamp_wukong_on_quantum_sim": True,
            "rented_qpu_is_not_wead_only": True,
        },
        "rewards": {
            "path": "/api/qchain/rewards/hardware",
            "allowed": False,
            "minted": 0,
        },
        "measured_at": table.get("measured_at"),
        "note": (
            "Reference curves and verifier source are public at "
            "https://github.com/Wead-live/quantum-matrix-chain; private validator keys remain off-repo."
        ),
        "timestamp": time.time(),
    }


if __name__ == "__main__":
    print(json.dumps({
        "ok": True,
        "families": epochs_payload()["false_reject_vs_sim"],
        "qrng": epochs_payload()["qrng"],
    }, indent=2))
