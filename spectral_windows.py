"""
Public ε windows — Phase E (WEAD_QMC_PHASE_E_WINDOWS_V1).

KS, number variance Σ², and K(t) ramp. A verifier can rerun this table
from the published seeds. Bind size stays M=32. Extract stays n=6.
gue_reject stays informational. Full QPE is not on the 30s path.
n=6 is not advertised as Haar.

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

from riemann_spectral import (
    CONSENSUS_N,
    MODEL_ID,
    _rng_from_seed,
    gue_eigenvalues,
    nearest_spacings,
    poisson_fake_eigenvalues,
    run_mode,
    unfold_semicircle,
)
from spectral_extract import (
    CHI_TABLE,
    EXTRACT_DEPTH,
    EXTRACT_MODEL,
    EXTRACT_N,
    EXTRACT_TMAX,
    N_TABLE,
    extract_from_seed,
    number_variance,
)

WINDOWS_MODEL = "spectral-windows-v1"
PAPER_URL = "/qmc-white-paper"
CACHE_PATH = Path(
    os.environ.get(
        "QMC_WINDOWS_CACHE_PATH",
        str(Path(__file__).resolve().parent / "data" / "qmc_spectral_windows.json"),
    )
)

KS_GUE_MAX = 0.22
KS_MARGIN = 0.02
DRAWS_KS = 32
DRAWS_KT = 16
BIND_M = CONSENSUS_N  # 32 — do not grow

CLASSICAL_FAMILY = "1D MPS / tensor-train contraction of C_s brickwork"
COST_X = {
    "name": "chi_star",
    "chi_star": 64,
    "also": "exact dense multiply ~ 2^(3n) as the trivial baseline",
    "model": "1D MPS cost ~ n · depth · chi^3",
    "live_n": EXTRACT_N,
    "live_cost": "trivial — laptop wins",
    "honest": True,
}

CS_ROTATION = {
    "family": EXTRACT_MODEL,
    "rotated": False,
    "trigger": (
        "A named classical algorithm with cost <= X produces a receipt "
        "inside the published KS / Sigma^2 / K(t) windows after the live "
        "family is no longer a classically-trivial toy."
    ),
    "action": (
        "Publish cs-kt-vN+1 (harder graph / depth). Historical seals keep "
        "their model id and still verify. New blocks use the new family."
    ),
    "why_not_now": (
        "Live extract is n=6 depth-8 1D brickwork. Chi<=64 already "
        "reproduces K(t). Rotating the toy does not change the honesty story."
    ),
}


def _pct(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(float(v) for v in values)
    idx = int(round((p / 100.0) * (len(ordered) - 1)))
    idx = min(max(idx, 0), len(ordered) - 1)
    return round(ordered[idx], 6)


def _summary(values: list[float]) -> dict[str, Any]:
    return {
        "n": len(values),
        "median": _pct(values, 50),
        "p10": _pct(values, 10),
        "p90": _pct(values, 90),
    }


def _bind_spacings(seed: str, kind: str) -> np.ndarray:
    rng = _rng_from_seed(seed)
    if kind == "poisson":
        eigs = poisson_fake_eigenvalues(BIND_M, rng)
    else:
        eigs = gue_eigenvalues(BIND_M, rng)
    lo, hi = float(eigs[0]), float(eigs[-1])
    span = hi - lo
    if span <= 1e-12:
        return np.array([], dtype=np.float64)
    scaled = -2.0 + 4.0 * (eigs - lo) / span
    return nearest_spacings(unfold_semicircle(scaled))


def diagonal_phase_form_factor(
    seed: str, n: int = EXTRACT_N, t_max: int = EXTRACT_TMAX
) -> list[float]:
    """Cheap classical fake: independent eigenphases (circular Poisson)."""
    rng = _rng_from_seed(f"diag|{seed}|{n}")
    dim = 1 << n
    phases = rng.uniform(0.0, 2.0 * math.pi, size=dim)
    out: list[float] = []
    for t in range(1, t_max + 1):
        tr = np.sum(np.exp(1j * t * phases))
        out.append(round(float(abs(tr) ** 2) / dim, 6))
    return out


def _mean_series(rows: list[list[float]]) -> list[float]:
    if not rows:
        return []
    width = min(len(row) for row in rows)
    return [round(float(np.mean([row[i] for row in rows])), 6) for i in range(width)]


def _p90_series(rows: list[list[float]]) -> list[float]:
    if not rows:
        return []
    width = min(len(row) for row in rows)
    return [_pct([row[i] for row in rows], 90) or 0.0 for i in range(width)]


def measure_windows() -> dict[str, Any]:
    """Deterministic ensemble. Same seeds → same table."""
    started = time.time()
    gue_ks_gue: list[float] = []
    gue_ks_poi: list[float] = []
    gue_nv: dict[str, list[float]] = {"L1": [], "L2": [], "L3": []}
    poi_ks_gue: list[float] = []
    poi_ks_poi: list[float] = []
    poi_nv: dict[str, list[float]] = {"L1": [], "L2": [], "L3": []}
    gue_like = 0
    poi_like = 0

    for i in range(DRAWS_KS):
        gseed = f"qmc-e-ks-gue-{i:02d}"
        pseed = f"qmc-e-ks-poi-{i:02d}"
        gue = run_mode("seed", n=BIND_M, seed=gseed)
        poi = run_mode("poisson", n=BIND_M, seed=pseed)
        gue_ks_gue.append(float(gue["ks_gue"]))
        gue_ks_poi.append(float(gue["ks_poisson"]))
        poi_ks_gue.append(float(poi["ks_gue"]))
        poi_ks_poi.append(float(poi["ks_poisson"]))
        if gue.get("gue_like"):
            gue_like += 1
        if poi.get("verdict") == "poisson-like":
            poi_like += 1
        gnv = number_variance(_bind_spacings(gseed, "gue"))
        pnv = number_variance(_bind_spacings(pseed, "poisson"))
        for key in ("L1", "L2", "L3"):
            if gnv.get(key) is not None:
                gue_nv[key].append(float(gnv[key]))
            if pnv.get(key) is not None:
                poi_nv[key].append(float(pnv[key]))

    cs_rows: list[list[float]] = []
    diag_rows: list[list[float]] = []
    extract_ks: list[float] = []
    for i in range(DRAWS_KT):
        seed = f"qmc-e-kt-{i:02d}"
        rec = extract_from_seed(seed, n=EXTRACT_N, depth=EXTRACT_DEPTH, t_max=EXTRACT_TMAX)
        cs_rows.append([float(v) for v in (rec.get("k_t") or [])])
        extract_ks.append(float(rec.get("ks_gue") or 1.0))
        diag_rows.append(diagonal_phase_form_factor(seed))

    times: dict[str, float] = {}
    bench_seed = "qmc-e-bench"
    for n in (6, 7, 8):
        t0 = time.time()
        extract_from_seed(bench_seed, n=n)
        times[f"n{n}_ms"] = round((time.time() - t0) * 1000.0, 1)

    table = {
        "model": WINDOWS_MODEL,
        "phase": "E",
        "measured_at": time.time(),
        "measure_ms": round((time.time() - started) * 1000.0, 1),
        "seeds": {
            "ks_gue": [f"qmc-e-ks-gue-{i:02d}" for i in range(DRAWS_KS)],
            "ks_poisson": [f"qmc-e-ks-poi-{i:02d}" for i in range(DRAWS_KS)],
            "k_t": [f"qmc-e-kt-{i:02d}" for i in range(DRAWS_KT)],
            "note": "Public. POST /gue or /extract with these seeds to rerun a row.",
        },
        "ks": {
            "M": BIND_M,
            "on_chain": True,
            "role": "published statistic — bind match is consensus; KS does not skip a height",
            "epsilon": {
                "ks_gue_max": KS_GUE_MAX,
                "margin_vs_poisson": KS_MARGIN,
                "gue_like_rule": "ks_gue + 0.02 < ks_poisson and ks_gue < 0.22",
            },
            "gue_draws": {
                "ks_gue": _summary(gue_ks_gue),
                "ks_poisson": _summary(gue_ks_poi),
                "gue_like_rate": round(gue_like / float(DRAWS_KS), 4),
            },
            "poisson_draws": {
                "ks_gue": _summary(poi_ks_gue),
                "ks_poisson": _summary(poi_ks_poi),
                "poisson_like_rate": round(poi_like / float(DRAWS_KS), 4),
            },
        },
        "number_variance": {
            "lengths": [1, 2, 3],
            "role": "published statistic — not a skip rule",
            "theory": {
                "poisson": "Sigma^2(L) = L",
                "gue": "Sigma^2(L) ~ (1/pi^2) ln(L) + const (Dyson-Mehta, large L)",
            },
            "gue_draws": {key: _summary(gue_nv[key]) for key in ("L1", "L2", "L3")},
            "poisson_draws": {key: _summary(poi_nv[key]) for key in ("L1", "L2", "L3")},
        },
        "k_t": {
            "n": EXTRACT_N,
            "depth": EXTRACT_DEPTH,
            "t_max": EXTRACT_TMAX,
            "normalization": "|Tr(U^t)|^2 / 2^n",
            "not_haar": True,
            "role": "published ramp — extract GUE verdict stays informational",
            "cs_brickwork_mean": _mean_series(cs_rows),
            "cs_brickwork_p90": _p90_series(cs_rows),
            "diagonal_poisson_mean": _mean_series(diag_rows),
            "extract_ks_gue": _summary(extract_ks),
            "note": (
                "Haar CUE has <|Tr(U^t)|^2> ~ t for t < N. Live n=6 brickwork "
                "is not advertised as Haar. Compare a seed to both means."
            ),
        },
        "timing": {
            "block_interval_s": 30,
            **times,
            "grown": False,
            "reason": (
                "n=8 is still classically trivial. Keep extract n=6 while "
                "30s + vote window hold. Do not put full QPE on this path."
            ),
        },
    }
    return table


def _load_or_measure() -> dict[str, Any]:
    if CACHE_PATH.exists():
        try:
            cached = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
            if cached.get("model") == WINDOWS_MODEL and cached.get("ks"):
                return cached
        except Exception:
            pass
    table = measure_windows()
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(table, indent=2), encoding="utf-8")
    except Exception:
        pass
    return table


def public_status() -> dict[str, Any]:
    return {
        "live": True,
        "phase": "E",
        "model": WINDOWS_MODEL,
        "bind_M": BIND_M,
        "extract_n": EXTRACT_N,
        "path": "/api/quantum/spectral/windows",
        "rerun": "/api/quantum/spectral/windows/rerun",
        "note": (
            "Public ε table (KS, Sigma^2, K(t)). Bind match is consensus. "
            "n=6 is not Haar. Full QPE is not on the 30s path."
        ),
    }


def windows_payload() -> dict[str, Any]:
    table = _load_or_measure()
    return {
        "success": True,
        "live": True,
        "phase": "E",
        "model": WINDOWS_MODEL,
        "paper": PAPER_URL,
        "consensus": {
            "gue_bind": "qsm_bind match only — KS gue-like does not skip a height",
            "extract_bind": "must recompute",
            "extract_gue_reject": False,
            "bind_M": BIND_M,
            "extract_n": EXTRACT_N,
            "extract_model": EXTRACT_MODEL,
            "gue_model": MODEL_ID,
            "hardware_poq": False,
        },
        "operator": {
            "not": "full QPE",
            "is": "C_s brickwork → eigenphases of U and K(t)=|Tr(U^t)|^2/2^n",
            "live_n": EXTRACT_N,
            "live_depth": EXTRACT_DEPTH,
            "not_haar": True,
        },
        "sample_size": N_TABLE,
        "epsilon": {
            "ks": table["ks"],
            "number_variance": table["number_variance"],
            "k_t": table["k_t"],
        },
        "classical_family": {
            "name": CLASSICAL_FAMILY,
            "cost_X": COST_X,
            "chi_table": CHI_TABLE,
        },
        "cs_rotation": CS_ROTATION,
        "timing": table["timing"],
        "seeds": table["seeds"],
        "measured_at": table.get("measured_at"),
        "rerun": {
            "one_seed": "GET /api/quantum/spectral/windows/rerun?seed=…",
            "row": "POST /api/quantum/spectral/gue or /extract with a published seed",
        },
        "note": (
            "Reference curves and verifier source are public at "
            "https://github.com/Wead-live/quantum-matrix-chain; private validator keys remain off-repo."
        ),
        "timestamp": time.time(),
    }


def _closer_kt(seed_kt: list[float], cs_mean: list[float], diag_mean: list[float]) -> str:
    if not seed_kt or not cs_mean or not diag_mean:
        return "unclear"
    n = min(len(seed_kt), len(cs_mean), len(diag_mean))
    d_cs = sum((seed_kt[i] - cs_mean[i]) ** 2 for i in range(n))
    d_diag = sum((seed_kt[i] - diag_mean[i]) ** 2 for i in range(n))
    if abs(d_cs - d_diag) < 1e-6:
        return "unclear"
    return "cs-brickwork" if d_cs < d_diag else "diagonal-poisson"


def rerun_payload(seed: str) -> dict[str, Any]:
    seed = str(seed or "").strip()[:200]
    if not seed:
        return {"success": False, "error": "seed required"}
    table = _load_or_measure()
    bind = run_mode("seed", n=BIND_M, seed=seed)
    spacings = _bind_spacings(seed, "gue")
    nv = number_variance(spacings)
    extract = extract_from_seed(seed, n=EXTRACT_N)
    ks_gue = float(bind.get("ks_gue") or 1.0)
    ks_poi = float(bind.get("ks_poisson") or 0.0)
    in_region = bool(ks_gue + KS_MARGIN < ks_poi and ks_gue < KS_GUE_MAX)
    kt = [float(v) for v in (extract.get("k_t") or [])]
    cs_mean = table.get("k_t", {}).get("cs_brickwork_mean") or []
    diag_mean = table.get("k_t", {}).get("diagonal_poisson_mean") or []
    return {
        "success": True,
        "seed": seed,
        "phase": "E",
        "model": WINDOWS_MODEL,
        "bind": {
            "M": BIND_M,
            "ks_gue": bind.get("ks_gue"),
            "ks_poisson": bind.get("ks_poisson"),
            "gue_like": bool(bind.get("gue_like")),
            "in_published_ks_region": in_region,
            "qsm_bind": (bind.get("commitment") or {}).get("qsm_bind"),
            "role": "statistic — not a skip rule",
        },
        "number_variance": nv,
        "extract": {
            "n": EXTRACT_N,
            "k_t": kt,
            "ks_gue": extract.get("ks_gue"),
            "gue_reject": False,
            "hardware_poq": False,
            "not_haar": True,
            "closer_to": _closer_kt(kt, cs_mean, diag_mean),
            "qsm_bind": extract.get("qsm_bind"),
        },
        "note": (
            "Rerun against the published table. Bind match is still the "
            "consensus check. n=6 is not Haar."
        ),
        "timestamp": time.time(),
    }


if __name__ == "__main__":
    payload = windows_payload()
    print(json.dumps({
        "ok": True,
        "ks_gue_median": payload["epsilon"]["ks"]["gue_draws"]["ks_gue"]["median"],
        "timing": payload["timing"],
        "rotated": payload["cs_rotation"]["rotated"],
        "bind_M": BIND_M,
        "extract_n": EXTRACT_N,
    }, indent=2))
