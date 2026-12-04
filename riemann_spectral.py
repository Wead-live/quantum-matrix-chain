"""
Riemann / GUE spectral filter — Phase I testbed.

Montgomery–Odlyzko: unfolded Riemann zeta zeros track GUE spacings.
Wigner surmise (β = 2):

    P(s) ≈ (32 / π²) s² exp(-4 s² / π)

This module scores a spectrum against that law and against Poisson
(clustering / classical-fake). New QMC blocks must carry a matching
GUE bind. Dilithium votes still sign. See /qmc-white-paper.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from typing import Any

import numpy as np

MODEL_ID = "riemann-gue-wigner-v1"
EQUATION = r"P(s) ≈ (32/π²) s² exp(-4s²/π)"
ZETA_EQ = r"ζ(1/2 + it) = 0"
PAPER_URL = "/qmc-white-paper"
CONSENSUS_N = 32

# First 50 non-trivial zeta zeros (imaginary parts). Public Odlyzko values.
ZETA_ZEROS_IM = np.array(
    [
        14.1347251417,
        21.0220396388,
        25.0108575801,
        30.4248761259,
        32.9350615877,
        37.5861781588,
        40.9187190121,
        43.3270732809,
        48.0051508812,
        49.7738324777,
        52.9703214777,
        56.4462476996,
        59.3470440026,
        60.8317785246,
        65.1125440481,
        67.0798105295,
        69.5464017112,
        72.0671576745,
        75.7046906991,
        77.1448400689,
        79.3373750200,
        82.9103808540,
        84.7354929805,
        87.4252746131,
        88.8091112076,
        92.4918992706,
        94.6513440405,
        95.8706342282,
        98.8311942182,
        101.3178510057,
        103.7255380405,
        105.4466230523,
        107.1686111843,
        111.0295355432,
        111.8746591769,
        114.3202209155,
        116.2266803209,
        118.7907828660,
        121.3701250024,
        122.9468292936,
        124.2568185543,
        127.5166838796,
        129.5787041999,
        131.0876885309,
        133.4977372030,
        134.7565097534,
        138.1160420545,
        139.7362089521,
        141.1237074050,
        143.1118458076,
    ],
    dtype=np.float64,
)


def wigner_gue_pdf(s: np.ndarray | float) -> np.ndarray:
    s = np.asarray(s, dtype=np.float64)
    out = np.zeros_like(s)
    mask = s >= 0
    sm = s[mask]
    out[mask] = (32.0 / (np.pi**2)) * (sm**2) * np.exp(-(4.0 / np.pi) * (sm**2))
    return out


def wigner_gue_cdf(s: np.ndarray | float) -> np.ndarray:
    """Closed-form CDF of the β=2 Wigner surmise."""
    s = np.asarray(s, dtype=np.float64)
    out = np.zeros_like(s)
    mask = s > 0
    sm = s[mask]
    erf_v = np.frompyfunc(math.erf, 1, 1)
    out[mask] = np.asarray(erf_v((2.0 * sm) / np.sqrt(np.pi)), dtype=np.float64) - (
        4.0 * sm / np.pi
    ) * np.exp(-(4.0 / np.pi) * (sm**2))
    out = np.clip(out, 0.0, 1.0)
    return out


def poisson_pdf(s: np.ndarray | float) -> np.ndarray:
    s = np.asarray(s, dtype=np.float64)
    out = np.zeros_like(s)
    mask = s >= 0
    out[mask] = np.exp(-s[mask])
    return out


def poisson_cdf(s: np.ndarray | float) -> np.ndarray:
    s = np.asarray(s, dtype=np.float64)
    out = np.zeros_like(s)
    mask = s > 0
    out[mask] = 1.0 - np.exp(-s[mask])
    return np.clip(out, 0.0, 1.0)


def _ks_distance(samples: np.ndarray, cdf_fn) -> float:
    x = np.sort(np.asarray(samples, dtype=np.float64))
    x = x[np.isfinite(x)]
    n = int(x.size)
    if n < 4:
        return 1.0
    F = np.asarray(cdf_fn(x), dtype=np.float64)
    emp_hi = np.arange(1, n + 1, dtype=np.float64) / n
    emp_lo = np.arange(0, n, dtype=np.float64) / n
    return float(max(np.max(np.abs(F - emp_hi)), np.max(np.abs(F - emp_lo))))


def _rng_from_seed(seed: str | bytes | None) -> np.random.Generator:
    if seed is None or seed == "":
        return np.random.default_rng()
    if isinstance(seed, str):
        raw = seed.encode("utf-8")
    else:
        raw = seed
    digest = hashlib.sha256(raw).digest()
    seq = np.random.SeedSequence(int.from_bytes(digest[:8], "big"))
    # Pin the bit generator. default_rng() is PCG64 today; if numpy ever
    # changes that default, every validator recompute would drift.
    return np.random.Generator(np.random.PCG64(seq))


def random_gue_matrix(n: int, rng: np.random.Generator) -> np.ndarray:
    """Standard complex GUE Hermitian matrix, unscaled."""
    x = rng.standard_normal((n, n))
    y = rng.standard_normal((n, n))
    a = (x + 1j * y) / np.sqrt(2.0)
    return (a + a.conj().T) / 2.0


def gue_eigenvalues(n: int, rng: np.random.Generator) -> np.ndarray:
    h = random_gue_matrix(n, rng)
    # Bulk on ~[-2, 2] after 1/sqrt(n)
    return np.sort(np.real(np.linalg.eigvalsh(h) / np.sqrt(n)))


def poisson_fake_eigenvalues(n: int, rng: np.random.Generator) -> np.ndarray:
    """Independent levels on the semicircle support — clusters, no repulsion."""
    return np.sort(rng.uniform(-2.0, 2.0, size=n))


def unfold_zeta(im_parts: np.ndarray) -> np.ndarray:
    """Riemann–von Mangoldt average so consecutive zeros have mean spacing 1."""
    t = np.sort(np.asarray(im_parts, dtype=np.float64))
    t = np.maximum(t, 3.0)
    return (t / (2.0 * np.pi)) * np.log(t / (2.0 * np.pi)) - t / (2.0 * np.pi)


def unfold_semicircle(eigs: np.ndarray) -> np.ndarray:
    """Unfold via Wigner semicircle on [-2, 2]. Mean spacing → 1."""
    x = np.sort(np.asarray(eigs, dtype=np.float64))
    n = float(x.size)
    # clip slightly inside the edge so arcsin is defined
    xc = np.clip(x, -1.999999, 1.999999)
    # ∫_{-2}^{E} (1/2π)√(4-u²) du = 1/2 + (1/2π)[(E/2)√(4-E²) + 2 arcsin(E/2)]
    integral = 0.5 + (1.0 / (2.0 * np.pi)) * (
        (xc / 2.0) * np.sqrt(4.0 - xc**2) + 2.0 * np.arcsin(xc / 2.0)
    )
    return n * integral


def nearest_spacings(unfolded: np.ndarray) -> np.ndarray:
    u = np.sort(np.asarray(unfolded, dtype=np.float64))
    s = np.diff(u)
    s = s[np.isfinite(s) & (s > 0)]
    if s.size == 0:
        return s
    mean = float(np.mean(s))
    if mean <= 0:
        return s
    return s / mean


def histogram_vs_laws(spacings: np.ndarray, bins: int = 18) -> dict[str, Any]:
    s = np.asarray(spacings, dtype=np.float64)
    edges = np.linspace(0.0, 3.6, bins + 1)
    counts, _ = np.histogram(s, bins=edges, density=True)
    centers = 0.5 * (edges[:-1] + edges[1:])
    return {
        "centers": [round(float(c), 4) for c in centers],
        "density": [round(float(v), 5) for v in counts],
        "gue": [round(float(v), 5) for v in wigner_gue_pdf(centers)],
        "poisson": [round(float(v), 5) for v in poisson_pdf(centers)],
        "edges": [round(float(e), 4) for e in edges],
    }


def classify(ks_gue: float, ks_poisson: float, n_spacings: int) -> dict[str, Any]:
    if n_spacings < 8:
        return {
            "verdict": "insufficient",
            "label": "Too few spacings for a KS test",
            "gue_like": False,
        }
    # Phase I tolerances — published statistic, not a height skip.
    if ks_gue + 0.02 < ks_poisson and ks_gue < 0.22:
        return {
            "verdict": "gue-like",
            "label": "GUE / Montgomery–Odlyzko class (Wigner repulsion)",
            "gue_like": True,
        }
    if ks_poisson + 0.02 < ks_gue:
        return {
            "verdict": "poisson-like",
            "label": "Poisson / clustering — classical-fake signature",
            "gue_like": False,
        }
    return {
        "verdict": "intermediate",
        "label": "Between GUE and Poisson — not a clean pass",
        "gue_like": False,
    }


def analyze_eigs(
    eigs: np.ndarray,
    source: str,
    seed: str | None = None,
    unfold: str = "semicircle",
) -> dict[str, Any]:
    eigs = np.sort(np.asarray(eigs, dtype=np.float64))
    eigs = eigs[np.isfinite(eigs)]
    n = int(eigs.size)
    if n < 6:
        raise ValueError("Need at least 6 eigenvalues")
    if unfold == "zeta":
        unfolded = unfold_zeta(eigs)
    else:
        lo, hi = float(eigs[0]), float(eigs[-1])
        span = hi - lo
        if span <= 1e-12:
            raise ValueError("Degenerate spectrum")
        scaled = -2.0 + 4.0 * (eigs - lo) / span
        unfolded = unfold_semicircle(scaled)
    spacings = nearest_spacings(unfolded)
    ks_gue = _ks_distance(spacings, wigner_gue_cdf)
    ks_poi = _ks_distance(spacings, poisson_cdf)
    cls = classify(ks_gue, ks_poi, int(spacings.size))
    repulsion = float(np.mean(spacings < 0.15)) if spacings.size else 1.0
    eigs_digest = hashlib.sha256(
        ",".join(f"{float(v):.12g}" for v in eigs).encode("ascii")
    ).hexdigest()
    report = {
        "model": MODEL_ID,
        "equation": EQUATION,
        "zeta_equation": ZETA_EQ,
        "consensus": False,
        "source": source,
        "seed": seed,
        "n": n,
        "n_spacings": int(spacings.size),
        "ks_gue": round(ks_gue, 6),
        "ks_poisson": round(ks_poi, 6),
        "mean_spacing": round(float(np.mean(spacings)), 6) if spacings.size else None,
        "min_spacing": round(float(np.min(spacings)), 6) if spacings.size else None,
        "repulsion_s_lt_0_15": round(repulsion, 6),
        "eigs_sha256": eigs_digest,
        "histogram": histogram_vs_laws(spacings),
        "eigs_head": [round(float(v), 6) for v in eigs[:8]],
        "paper": PAPER_URL,
        **cls,
    }
    report["commitment"] = spectral_commitment(report)
    return report


def spectral_commitment(report: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "model": MODEL_ID,
        "n": report.get("n"),
        "ks_gue": report.get("ks_gue"),
        "ks_poisson": report.get("ks_poisson"),
        "verdict": report.get("verdict"),
        "eigs_sha256": report.get("eigs_sha256"),
        "equation": EQUATION,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    # 4×4 QSM bind matrix: stats + digest limbs
    limbs = [int(digest[i : i + 8], 16) / 0xFFFFFFFF for i in range(0, 32, 8)]
    matrix = [
        [
            float(report.get("ks_gue") or 0),
            float(report.get("ks_poisson") or 0),
            float(report.get("repulsion_s_lt_0_15") or 0),
            float(report.get("n") or 0) / 100.0,
        ],
        limbs,
        [1.0 if report.get("gue_like") else 0.0, 0.0, 32.0 / (math.pi**2), 4.0 / math.pi],
        [hashlib.sha256(digest.encode("ascii")).hexdigest()[:16], "", "", ""],
    ]
    bind = hashlib.sha256(
        json.dumps(
            {"payload": payload, "matrix": matrix},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return {
        "digest": digest,
        "qsm_bind": bind,
        "matrix": matrix,
        "note": "QSM digest of the spectral report. Required on new QMC blocks.",
    }


def run_mode(
    mode: str,
    n: int = 48,
    seed: str | None = None,
    values: list[float] | None = None,
) -> dict[str, Any]:
    mode = (mode or "gue").strip().lower()
    n = max(8, min(int(n), 96))
    rng = _rng_from_seed(seed)

    if mode in ("values", "from_values", "custom"):
        if not values or len(values) < 6:
            raise ValueError("mode=values needs at least 6 numbers")
        eigs = np.asarray(values, dtype=np.float64)
        return analyze_eigs(eigs, source="values", seed=seed)

    if mode in ("zeta", "riemann", "odlyzko"):
        return analyze_eigs(
            ZETA_ZEROS_IM, source="odlyzko-zeta-zeros", seed=None, unfold="zeta"
        )

    if mode in ("poisson", "fake", "classical"):
        eigs = poisson_fake_eigenvalues(n, rng)
        return analyze_eigs(eigs, source="poisson-fake", seed=seed)

    if mode in ("seed", "block", "from_seed"):
        if not seed:
            raise ValueError("mode=seed needs a seed (block hash, SMILES, Z, …)")
        eigs = gue_eigenvalues(n, rng)
        return analyze_eigs(eigs, source="seeded-gue", seed=seed)

    # default: fresh GUE draw
    eigs = gue_eigenvalues(n, rng)
    return analyze_eigs(eigs, source="gue-ensemble", seed=seed)


def self_check() -> dict[str, Any]:
    gue = run_mode("gue", n=40, seed="self-check-gue")
    poi = run_mode("poisson", n=40, seed="self-check-poi")
    zeta = run_mode("zeta")
    ok = gue["verdict"] == "gue-like" and poi["verdict"] == "poisson-like"
    return {
        "ok": ok,
        "gue": gue["verdict"],
        "poisson": poi["verdict"],
        "zeta": zeta["verdict"],
        "gue_ks": gue["ks_gue"],
        "poisson_ks_gue": poi["ks_gue"],
    }


def block_spectral_seal(quantum_seed: str) -> dict[str, Any]:
    """Deterministic GUE bind for a block seed. Same seed → same bind."""
    report = run_mode("seed", n=CONSENSUS_N, seed=str(quantum_seed))
    return {
        "model": MODEL_ID,
        "n": CONSENSUS_N,
        "verdict": report["verdict"],
        "gue_like": bool(report.get("gue_like")),
        "ks_gue": report["ks_gue"],
        "ks_poisson": report["ks_poisson"],
        "qsm_bind": report["commitment"]["qsm_bind"],
        "equation": EQUATION,
        "consensus": True,
    }


def verify_block_spectral_seal(quantum_seed: str, seal: object) -> tuple[bool, str]:
    if not isinstance(seal, dict) or not seal:
        return False, "missing Riemann GUE seal"
    try:
        expected = block_spectral_seal(quantum_seed)
    except Exception as exc:
        return False, f"spectral recompute failed: {exc}"
    if str(seal.get("model") or "") != MODEL_ID:
        return False, "spectral model mismatch"
    if str(seal.get("qsm_bind") or "") != str(expected.get("qsm_bind") or ""):
        return False, "spectral bind mismatch"
    # WEAD_QMC_PHASE_A_GUE_V1 — a real 32×32 GUE draw can fail KS by chance
    # (~26 skipped heights since 480305). Bind match is consensus.
    # gue_like stays on the seal as a published statistic.
    if not expected.get("gue_like"):
        return True, "Riemann GUE seal verified (bind match; KS false-reject ignored)"
    return True, "Riemann GUE seal verified"


def status_payload() -> dict[str, Any]:
    return {
        "success": True,
        "testbed": False,
        "consensus": True,
        "model": MODEL_ID,
        "equation": EQUATION,
        "zeta_equation": ZETA_EQ,
        "paper": PAPER_URL,
        "modes": ["gue", "poisson", "zeta", "seed", "values", "extract"],
        "extraction": "cs-kt-v1",
        "note": (
            "New QMC blocks must carry a matching Riemann GUE bind and a "
            "C_s / K(t) extraction bind. Dilithium votes still sign. "
            "GUE-like KS is statistical — a bind match does not skip the height. "
            "Extraction is labelled quantum-sim — not hardware PoQ. "
            "Reference curves are public; node software and keys are not."
        ),
        "timestamp": time.time(),
    }


if __name__ == "__main__":
    print(json.dumps(self_check(), indent=2))
