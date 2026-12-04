"""
C_s → K(t) spectral extraction — Phase I operator.

Not full QPE. Seed derives a chaotic brickwork unitary U. We take
eigenphases and the spectral form factor K(t) = |Tr(U^t)|² / 2^n.

On-chain n=6 is a labelled simulator. Bind must recompute. GUE verdict
is informational (finite-n circuit is not Haar). Hardware PoQ is false.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from typing import Any

import numpy as np

from riemann_spectral import (
    EQUATION,
    MODEL_ID,
    _ks_distance,
    _rng_from_seed,
    poisson_cdf,
    wigner_gue_cdf,
)

EXTRACT_MODEL = "cs-kt-v1"
EXTRACT_N = 6
EXTRACT_DEPTH = 8
EXTRACT_TMAX = 12
BETA = 2
PAPER_URL = "/qmc-white-paper"

# Published Phase I floors — not the live n=6 toy.
N_TABLE = [
    {
        "M": 8,
        "ks_power": "weak",
        "note": "Do not reject Poisson at this M",
        "on_chain": False,
    },
    {
        "M": 16,
        "ks_power": "low",
        "note": "Direction only",
        "on_chain": False,
    },
    {
        "M": 32,
        "ks_power": "usable",
        "note": "Live GUE bind size",
        "on_chain": True,
    },
    {
        "M": 48,
        "ks_power": "good",
        "note": "Lab default for Wigner vs Poisson",
        "on_chain": False,
    },
    {
        "M": 80,
        "ks_power": "strong",
        "note": "Target for extracted eigenphases",
        "on_chain": False,
    },
]

CHI_TABLE = [
    {
        "n": 6,
        "dim": 64,
        "exact": "trivial",
        "mps_chi16": "trivial",
        "mps_chi64": "trivial",
        "hardware_poq": False,
        "live_extract": True,
    },
    {
        "n": 8,
        "dim": 256,
        "exact": "laptop",
        "mps_chi16": "easy",
        "mps_chi64": "easy",
        "hardware_poq": False,
        "live_extract": False,
    },
    {
        "n": 12,
        "dim": 4096,
        "exact": "laptop/GPU",
        "mps_chi16": "often enough",
        "mps_chi64": "usually enough",
        "hardware_poq": False,
        "live_extract": False,
    },
    {
        "n": 16,
        "dim": 65536,
        "exact": "heavy",
        "mps_chi16": "1D maybe",
        "mps_chi64": "cost climbs",
        "hardware_poq": False,
        "live_extract": False,
    },
    {
        "n": 24,
        "dim": 16777216,
        "exact": "supercomputer",
        "mps_chi16": "chi wall if deep / not 1D",
        "mps_chi64": "chi wall",
        "hardware_poq": False,
        "live_extract": False,
        "note": "Rotate C_s if a named algorithm under cost X passes K(t)",
    },
]


def _su2(theta: float, phi: float, lam: float) -> np.ndarray:
    c = math.cos(theta / 2.0)
    s = math.sin(theta / 2.0)
    return np.array(
        [
            [c, -math.e ** (1j * lam) * s],
            [math.e ** (1j * phi) * s, math.e ** (1j * (phi + lam)) * c],
        ],
        dtype=np.complex128,
    )


def _embed_1q(n: int, q: int, u2: np.ndarray) -> np.ndarray:
    ops = [np.eye(2, dtype=np.complex128) for _ in range(n)]
    ops[q] = u2
    out = ops[0]
    for op in ops[1:]:
        out = np.kron(out, op)
    return out


def _cz(n: int, i: int, j: int) -> np.ndarray:
    dim = 1 << n
    u = np.eye(dim, dtype=np.complex128)
    bit_i = 1 << (n - 1 - i)
    bit_j = 1 << (n - 1 - j)
    for b in range(dim):
        if (b & bit_i) and (b & bit_j):
            u[b, b] = -1.0
    return u


def circuit_unitary(seed: str, n: int = EXTRACT_N, depth: int = EXTRACT_DEPTH) -> np.ndarray:
    """Chaotic brickwork: seed-derived SU(2) + CZ. Non-Clifford by construction."""
    rng = _rng_from_seed(f"Cs|{seed}|{n}|{depth}")
    dim = 1 << n
    u = np.eye(dim, dtype=np.complex128)
    for d in range(depth):
        layer = np.eye(dim, dtype=np.complex128)
        for q in range(n):
            th, ph, lam = rng.uniform(0.0, 2.0 * math.pi, size=3)
            layer = _embed_1q(n, q, _su2(float(th), float(ph), float(lam))) @ layer
        offset = d % 2
        for q in range(offset, n - 1, 2):
            layer = _cz(n, q, q + 1) @ layer
        u = layer @ u
    return u


def form_factor(u: np.ndarray, t_max: int = EXTRACT_TMAX) -> list[float]:
    dim = u.shape[0]
    ut = np.eye(dim, dtype=np.complex128)
    out: list[float] = []
    for _ in range(1, t_max + 1):
        ut = ut @ u
        out.append(round(float(abs(np.trace(ut)) ** 2) / dim, 6))
    return out


def eigenphases(u: np.ndarray) -> np.ndarray:
    ev = np.linalg.eigvals(u)
    return np.sort(np.angle(ev))


def circular_spacings(phases: np.ndarray) -> np.ndarray:
    p = np.sort(np.asarray(phases, dtype=np.float64))
    if p.size < 3:
        return np.array([], dtype=np.float64)
    diffs = np.diff(p)
    wrap = (p[0] + 2.0 * math.pi) - p[-1]
    s = np.concatenate([diffs, [wrap]])
    s = s[s > 0]
    mean = float(np.mean(s))
    if mean <= 0:
        return s
    return s / mean


def number_variance(spacings: np.ndarray, lengths: tuple[float, ...] = (1.0, 2.0, 3.0)) -> dict[str, float]:
    s = np.asarray(spacings, dtype=np.float64)
    if s.size < 6:
        return {f"L{int(L)}": None for L in lengths}  # type: ignore[misc]
    pos = np.concatenate([[0.0], np.cumsum(s)])
    out: dict[str, float] = {}
    for L in lengths:
        counts = []
        step = max(L / 2.0, 0.5)
        start = 0.0
        while start + L <= float(pos[-1]) + 1e-9:
            counts.append(int(np.sum((pos >= start) & (pos < start + L))))
            start += step
        out[f"L{int(L)}"] = round(float(np.var(counts)), 5) if len(counts) > 1 else None  # type: ignore[assignment]
    return out


def _bind(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def extract_from_seed(
    seed: str,
    n: int = EXTRACT_N,
    depth: int = EXTRACT_DEPTH,
    t_max: int = EXTRACT_TMAX,
) -> dict[str, Any]:
    n = max(3, min(int(n), 8))
    depth = max(2, min(int(depth), 16))
    t_max = max(4, min(int(t_max), 16))
    u = circuit_unitary(seed, n=n, depth=depth)
    phases = eigenphases(u)
    spacings = circular_spacings(phases)
    ks_gue = _ks_distance(spacings, wigner_gue_cdf) if spacings.size >= 4 else 1.0
    ks_poi = _ks_distance(spacings, poisson_cdf) if spacings.size >= 4 else 1.0
    kt = form_factor(u, t_max=t_max)
    eigs_digest = hashlib.sha256(
        ",".join(f"{float(v):.10f}" for v in phases).encode("ascii")
    ).hexdigest()
    gue_like = bool(ks_gue + 0.02 < ks_poi and ks_gue < 0.22)
    core = {
        "model": EXTRACT_MODEL,
        "n": n,
        "depth": depth,
        "beta": BETA,
        "k_t": kt,
        "ks_gue": round(ks_gue, 6),
        "ks_poisson": round(ks_poi, 6),
        "eigs_sha256": eigs_digest,
        "equation": EQUATION,
        "ref_model": MODEL_ID,
    }
    receipt = {
        **core,
        "verdict": "gue-like" if gue_like else "informational",
        "gue_like": gue_like,
        "gue_reject": False,
        "hardware_poq": False,
        "backend": "quantum-sim",
        "extraction": "eigenphases+K(t) of C_s",
        "number_variance": number_variance(spacings),
        "n_spacings": int(spacings.size),
        "consensus": True,
        "paper": PAPER_URL,
        "note": (
            "Bind must recompute. GUE verdict is informational at n=6. "
            "Not hardware PoQ. Dilithium still signs."
        ),
        "timestamp": time.time(),
    }
    receipt["qsm_bind"] = _bind(core)
    return receipt


def verify_extraction_seal(seed: str, seal: object) -> tuple[bool, str]:
    if not isinstance(seal, dict) or not seal:
        return False, "missing C_s / K(t) extraction"
    try:
        n = int(seal.get("n") or EXTRACT_N)
        depth = int(seal.get("depth") or EXTRACT_DEPTH)
        t_max = len(seal.get("k_t") or []) or EXTRACT_TMAX
        expected = extract_from_seed(str(seed), n=n, depth=depth, t_max=t_max)
    except Exception as exc:
        return False, f"extraction recompute failed: {exc}"
    if str(seal.get("model") or "") != EXTRACT_MODEL:
        return False, "extraction model mismatch"
    if str(seal.get("qsm_bind") or "") != str(expected.get("qsm_bind") or ""):
        return False, "extraction bind mismatch"
    if bool(seal.get("hardware_poq")):
        return False, "hardware_poq claimed on sim extraction"
    return True, "C_s / K(t) extraction verified"


def protocol_payload() -> dict[str, Any]:
    return {
        "success": True,
        "operator": {
            "name": "E",
            "not": "full QPE",
            "is": "C_s brickwork → eigenphases of U and K(t)=|Tr(U^t)|^2/2^n",
            "beta": BETA,
            "live_n": EXTRACT_N,
            "live_depth": EXTRACT_DEPTH,
            "t_max": EXTRACT_TMAX,
            "hardware_poq": False,
        },
        "sample_size": N_TABLE,
        "classical_chi": CHI_TABLE,
        "reject_rule": {
            "gue_bind": "required + must recompute (qsm_bind). KS gue-like does not skip a height",
            "extraction_bind": "required + must recompute",
            "extraction_gue_verdict": "informational at n=6",
            "quantum_sim": "never hardware PoQ",
        },
        "paper": PAPER_URL,
        "timestamp": time.time(),
    }
